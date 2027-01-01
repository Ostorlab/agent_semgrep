"""Utilities for Semgrep Agent"""

import ast
import dataclasses
import functools
import json
import logging
import mimetypes
import os
import pathlib
import re
import textwrap
from collections.abc import Iterator
from typing import Any
from urllib import parse

import magic
import requests
import tenacity
from ostorlab.agent.kb import kb
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import (
    agent_report_vulnerability_mixin as vulnerability_mixin,
)
from ostorlab.assets import android_store
from ostorlab.assets import asset as os_asset
from ostorlab.assets import harmonyos_store
from ostorlab.assets import ios_store
from ostorlab.assets import repository as repository_asset
from ostorlab.assets import repository_archive as repository_archive_asset

LINE_SIZE_MAX = 5000
DOWNLOAD_REQUEST_TIMEOUT = 60
NUMBER_RETRIES = 3

# Upstream semgrep registry rules are downloaded fresh at scan time (--config auto),
# so rule-level false positives are filtered agent-side here.
_INSUFFICIENT_POSTMESSAGE_ORIGIN_VALIDATION_RULE = (
    "insufficient-postmessage-origin-validation"
)
# Match the complete known SDK handler; extra statements must remain reportable.
_SCOPED_SDK_MUTE_HANDLER_PATTERN = re.compile(
    r"""window\s*\.\s*addEventListener\s*\(\s*["']message["']\s*,\s*event\s*=>\s*\{\s*"""
    r"const\s+data\s*=\s*event\s*\.\s*data\s*;\s*"
    r"""if\s*\(\s*typeof\s+data\s*===\s*["']object["']\s*&&\s*"""
    r"data\s*!==\s*null\s*&&\s*"
    r"""data\s*\.\s*command\s*===\s*["']nimbusMute["']\s*&&\s*"""
    r"""typeof\s+data\s*\.\s*muted\s*===\s*["']boolean["']\s*\)\s*\{\s*"""
    r"window\s*\.\s*nimbus\s*\.\s*muted\s*=\s*data\s*\.\s*muted\s*;\s*"
    r"event\s*\.\s*stopImmediatePropagation\s*\(\s*\)\s*;?\s*"
    r"\}\s*\}\s*\)\s*;?\s*"
)
# Amazon DTBiOSSDK telemetry logger: appends a message's own field into an in-memory
# array, with no DOM / navigation / eval sink. The origin check is irrelevant here.
_MESSAGE_TELEMETRY_LISTENER_PATTERN = re.compile(
    r"""addEventListener\s*\(\s*["']message["']\s*,\s*function\s*\(\s*e\s*\)\s*\{""",
    re.DOTALL,
)
_MESSAGE_TELEMETRY_PUSH_PATTERN = re.compile(
    r"e\s*\.\s*data\s*&&\s*e\s*\.\s*data\s*\.\s*hasOwnProperty\s*\(\s*[\"'][\w$]+[\"']\s*\)"
    r"\s*&&\s*window\s*\.\s*[\w$]+\s*\.\s*push\s*\(",
    re.DOTALL,
)
# Any handler that flows message data into one of these sinks is NOT the benign
# telemetry shape and must stay reported.
_MESSAGE_TELEMETRY_SINK_PATTERN = re.compile(
    r"(?:\.\s*(?:innerHTML|outerHTML|srcdoc|src|href)"
    r"|\[\s*[\"'](?:innerHTML|outerHTML|srcdoc|src|href)[\"']\s*\]"
    r"|(?:[A-Za-z_$][\w$]*\s*\.\s*)?location(?:\s*\.\s*[A-Za-z_$][\w$]*)?"
    r"|(?:window|document)\s*\.\s*cookie)"
    r"\s*(?:[+\-/%^]|\*\*?|&&?|\|\|?|<<|>>>?|\?\?)?="
    r"|\.\s*(?:append|prepend|after|before|wrap|replaceWith)\s*\("
    r"|\.\s*(?:appendChild|insertBefore|insertAdjacent(?:HTML|Element|Text))\s*\("
    r"|document\s*\.\s*write\(|eval\("
    r"|location\s*\.\s*assign\(|location\s*\.\s*replace\("
    r"|window\s*\.\s*open\(|setTimeout\("
    r"|\bnew\s*Function\(|\bFunction\(|\.\s*setAttribute\s*\(|\.\s*html\(",
    re.DOTALL,
)
# Benign iframe-hide message listener: the handler reacts to one fixed command - a
# string-literal comparison of the message data, such as
# `event.data === "CLOSE_IFRAME"` - and only toggles an element's visibility with a
# `style.display` assignment (hiding an iframe). No message data reaches a DOM,
# navigation or eval sink, so the missing origin check cannot produce the XSS the
# rule claims. A handler that also flows message data into a dangerous sink stays
# reported.
_MESSAGE_LISTENER_PATTERN = re.compile(
    r"""addEventListener\s*\(\s*["']message["']\s*,\s*"""
    r"""(?:\(\s*(?P<wrapped>[A-Za-z_$][\w$]*)\s*\)|(?P<bare>[A-Za-z_$][\w$]*))\s*=>\s*\{""",
    re.DOTALL,
)
_MESSAGE_CONSTANT_COMMAND_GUARD_PATTERN = re.compile(
    r"""\bif\s*\(\s*(?:"""
    r"""(?P<left>[A-Za-z_$][\w$]*)\s*\.\s*data\s*(?:===|==|!==|!=)\s*["'][^"'\n]*["']"""
    r"""|["'][^"'\n]*["']\s*(?:===|==|!==|!=)\s*(?P<right>[A-Za-z_$][\w$]*)\s*\.\s*data"""
    r""")\s*\)\s*\{"""
)
_MESSAGE_STYLE_DISPLAY_PATTERN = re.compile(
    r"""\.style\s*(?:\.\s*display|\[\s*["']display["']\s*\])\s*=\s*["'][^"'\n]*["']"""
)

# Upstream semgrep JS browser audit rule `wildcard-postmessage-configuration`
# (id javascript.browser.security.wildcard-postmessage-configuration) flags ANY
# `$OBJECT.postMessage(..., "*", ...)` regardless of the payload. A constant
# string-literal message ships in the bundle itself, so broadcasting it to every
# origin discloses nothing; only a dynamic/variable payload is a real disclosure.
_WILDCARD_POSTMESSAGE_RULE = "wildcard-postmessage-configuration"
# Only a complete two-argument call is benign; transferring a MessagePort is not.
_CONSTANT_POSTMESSAGE_PATTERN = re.compile(
    r"""\s*(?:[A-Za-z_$][\w$]*\s*\.\s*)+postMessage\s*\(\s*"""
    r"""(?:"[^"\\]*"|'[^'\\]*')\s*,\s*(?:"\*"|'\*')\s*\)\s*;?\s*"""
)

_LOGGER_CREDENTIAL_DISCLOSURE_RULE = "python-logger-credential-disclosure"
# Credential keywords the upstream rule looks for inside the logged format string
# (rule regex: (?i).*(api.key|secret|credential|token|password).*\%s.*).
_LOGGER_CREDENTIAL_KEYWORDS = ("api.key", "secret", "credential", "token", "password")
_LOGGER_CREDENTIAL_FORMAT_STRING_PATTERN = re.compile(
    r"""(['"])([^'"]*%[sd][^'"]*)\1"""
)
_LOGGER_CREDENTIAL_ID_FORMAT_PATTERN = re.compile(
    r"(?i)(?:\b\w*_id\b|\bwith\s+id\b|\bid\s*[=:])"
)
_LOGGER_CREDENTIAL_EVENT_FORMAT_PATTERN = re.compile(
    r"(?i)\b(?:api[\s_.-]*key|secret|credential|token|password)s?\s+"
    r"(?:was\s+)?(?:refused|rejected|denied|invalid|expired|missing|not\s+found|"
    r"failed|revoked|required)\b"
)
_EXCEPTION_VARIABLE_NAMES = frozenset({"e", "ex", "exc", "err", "error", "exception"})

# The upstream unsafe-formatstring taint rule (CWE-134) has two sinks: a browser
# `console.$LOG(...)` call and a server-side `$UTIL.format(...)` call. Forging a
# format specifier inside a browser console.* message only alters cosmetic console
# output — no code execution, data exposure or server-side effect — so the
# console.* sink is a false positive for client-side JavaScript. The util.format
# sink stays reported.
_UNSAFE_FORMAT_STRING_RULE = "unsafe-formatstring"
_CONSOLE_LOG_CALL_PATTERN = re.compile(r"\bconsole\s*\.\s*[A-Za-z_$][\w$]*\s*\(")

# Only the confirmed Express SQL snippet false positive is suppressed inside
# workflow paths. Actions security rules, secrets and unknown rules stay reportable.
_CI_WORKFLOW_PATH_PATTERN = re.compile(r"(?:^|/)\.github/workflows/")
_CI_EMBEDDED_SOURCE_FP_RULE = "express-sequelize-injection"

# The upstream GitHub Actions run-shell-injection rule flags every listed
# `github` context interpolated in a `run:` step, without distinguishing
# maintainer-controlled values from attacker-controlled ones. `github.base_ref`
# is the pull request's target branch in the base repository — chosen by the
# repository maintainers, not by the pull-request author, who controls
# `github.head_ref` or `github.event.*`. Only a run step whose every
# `${{ ... }}` interpolation is `github.base_ref` is suppressed; any
# attacker-controlled or unknown expression keeps the finding reportable.
_RUN_SHELL_INJECTION_RULE = "run-shell-injection"
_GITHUB_EXPRESSION_PATTERN = re.compile(r"\$\{\{(?P<expression>.*?)\}\}", re.DOTALL)
_MAINTAINER_CONTROLLED_GITHUB_CONTEXTS = frozenset({"github.base_ref"})

# The JDK ships its Nashorn JavaScript engine as bundled resources under
# `org/openjdk/nashorn/internal/runtime/resources/` (for example parser.js, the
# engine's own regex-literal parser). The upstream eval-detected rule flags every
# non-constant eval(...) call, including these engine internals, which are
# framework code shipped with the runtime, not application logic. Only that rule
# is suppressed inside the Nashorn engine resource path; application eval() and
# every other rule stay reportable.
_EVAL_DETECTED_RULE = "eval-detected"
_NASHORN_ENGINE_RESOURCE_PATH_PATTERN = re.compile(
    r"(?:^|/)org/openjdk/nashorn/internal/runtime/resources/"
)

# Google's Firebase Instance ID (firebase-iid) SDK ships its own RSA key-pair
# setup under `com/google/firebase/iid/`: the obfuscated class apps bundle
# calls KeyPairGenerator.getInstance("RSA") and then initialize(2048) to build
# the token-registration key. The upstream weak-rsa rule flags every RSA
# initialize() below 3072 bits, so this bundled SDK's key creation is reported
# as if the application had chosen a weak key size. Only that rule is
# suppressed inside the Firebase IID SDK package path; application RSA key
# generation and every other rule stay reportable.
_WEAK_RSA_RULE = "use-of-weak-rsa-key"
_FIREBASE_IID_SDK_PATH_PATTERN = re.compile(r"(?:^|/)com/google/firebase/iid/")

# Google Play Services (GMS) is bundled as third-party library code inside apps
# under `com/google/android/gms/`. Its internal classes deserialize Base64-encoded
# maps with `new ObjectInputStream(...)` for their own state; the upstream
# object-deserialization rule flags every ObjectInputStream construction without
# a provenance check, so this library-internal deserialization is reported as if
# application code deserialized untrusted input. Only that rule is suppressed
# inside the GMS package path; application deserialization and every other rule
# stay reportable.
_OBJECT_DESERIALIZATION_RULE = "object-deserialization"
_GOOGLE_PLAY_SERVICES_PATH_PATTERN = re.compile(r"(?:^|/)com/google/android/gms/")

# The upstream unknown-value-with-script-tag rule is a heuristic that flags a
# variable assigned from a call and later placed in a string containing
# `<script>`. In a JavaScript/TypeScript unit-test file (a Jest `*.test.ts` or
# `*.spec.ts` file, or any file under `__tests__/`) that variable is test
# fixture data, not code executed with attacker-controlled input in production.
# Only that rule inside test-file paths is suppressed; the same rule in runtime
# code and every other rule stay reportable.
_UNKNOWN_VALUE_WITH_SCRIPT_TAG_RULE = "unknown-value-with-script-tag"
_JAVASCRIPT_TEST_FILE_PATH_PATTERN = re.compile(
    r"(?:\.(?:test|spec)\.[cm]?[jt]sx?$)|(?:^|/)(?:__tests__|__test__)/"
)

# The upstream unverified-ssl-context rule matches every
# `ssl._create_unverified_context(...)` call and every assignment of
# `ssl._create_default_https_context` to it. Local example and test scripts
# (a file under `examples/` or `tests/`, or a `test_*.py`/`*_test.py`/
# `example*.py`/`*_example.py` module) are not the shipped service's runtime
# connections, so disabling certificate verification there does not affect
# production traffic. Only the unverified-ssl-context rule inside such an
# example or test path is suppressed; production code and every other rule
# stay reportable.
_UNVERIFIED_SSL_CONTEXT_RULE = "unverified-ssl-context"
_PYTHON_TEST_OR_EXAMPLE_PATH_PATTERN = re.compile(
    r"(?:^|/)(?:examples?|tests?)/"
    r"|(?:^|/)(?:(?:tests?|examples?)(?:_[^/]*)?|[^/]*_(?:test|example))\.py$"
)

# The upstream detected-private-key rule matches any PEM private-key block
# with sufficient entropy, regardless of where the file lives. A generated
# example or fixture key file committed under an `examples/` tree is a
# throwaway local credential, not an application secret. Only that rule on
# key-material files (or explicitly sample-named keys) inside an example
# directory is suppressed; example config/script files that merely embed a PEM
# block, production paths, lookalike directories and every other rule stay
# reportable.
_DETECTED_PRIVATE_KEY_RULE = "detected-private-key"
_EXAMPLE_DIRECTORY_PATH_PATTERN = re.compile(r"(?:^|/)examples?/")
_PRIVATE_KEY_MATERIAL_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks")
_SAMPLE_KEY_NAME_PATTERN = re.compile(
    r"(?:example|sample|dummy|fake).*(?:key|secret|tls|cert|private)"
    r"|(?:key|secret|tls|cert|private).*(?:example|sample|dummy|fake)",
    re.IGNORECASE,
)

# The upstream no-new-privileges rule flags every Docker Compose service without
# `security_opt: [no-new-privileges:true]`. Example/reference compose fixtures
# shipped under an example directory (`example/`, `examples/`, or a
# `*-example`/`*_example` fixture segment such as
# `infra/rabbitmq-cluster-example/`) are local references, not deployed service
# definitions, so the hardening requirement does not apply there. Only that rule
# inside such an example directory is suppressed; production compose
# deployments, lookalike directories and every other rule stay reportable.
_NO_NEW_PRIVILEGES_RULE = "no-new-privileges"
_EXAMPLE_FIXTURE_DIRECTORY_PATH_PATTERN = re.compile(r"(?:^|/)(?:[^/]*[-_])?examples?/")

# The upstream insecure-file-permissions rule flags any group/other execute
# bit, including the conventional 0755 of an executable script or shim. Its
# suggested 0644 mode is equally world-readable, so for a file meant to be
# executed the only difference is the execute bit it needs and no secret is
# exposed. Only a mode expression that resolves to exactly 0755 (no
# group/other write and no setuid/setgid/sticky bit) is suppressed; more
# permissive modes and dynamic expressions stay reportable.
_INSECURE_FILE_PERMISSIONS_RULE = "insecure-file-permissions"
_STANDARD_EXECUTABLE_FILE_MODE = 0o755
_STAT_PERMISSION_BITS = {
    "S_ISUID": 0o4000,
    "S_ISGID": 0o2000,
    "S_ISVTX": 0o1000,
    "S_IRUSR": 0o400,
    "S_IWUSR": 0o200,
    "S_IXUSR": 0o100,
    "S_IREAD": 0o400,
    "S_IWRITE": 0o200,
    "S_IEXEC": 0o100,
    "S_IRWXU": 0o700,
    "S_IRGRP": 0o040,
    "S_IWGRP": 0o020,
    "S_IXGRP": 0o010,
    "S_IRWXG": 0o070,
    "S_IROTH": 0o004,
    "S_IWOTH": 0o002,
    "S_IXOTH": 0o001,
    "S_IRWXO": 0o007,
}

# The upstream incomplete-sanitization rule flags every one-shot
# `.replace($CHAR, ...)` for a single metacharacter, warning that a non-global
# replace could bypass output escaping. It cannot distinguish output escaping
# from numeric formatting such as stripping a percent sign before parseFloat or
# dividing by 100. Only the incomplete-sanitization rule, only a `%` replacement
# with an empty replacement string (from the `$CHAR` metavariable, or the exact
# replacement idiom when the metavariable is absent), and only inside a numeric
# parse context are suppressed; escaping replacements and other metacharacters
# stay reportable.
_INCOMPLETE_SANITIZATION_RULE = "incomplete-sanitization"
_PERCENT_STRIP_REPLACE_PATTERN = re.compile(
    r"""\.replace\s*\(\s*["']%["']\s*,\s*(?:"\s*"|'\s*')\s*\)"""
)
_PERCENT_NUMERIC_CONTEXT_PATTERN = re.compile(
    r"""(?:\bparseFloat\s*\(|\bparseInt\s*\(|\bNumber\s*\(|"""
    r"""\.endsWith\s*\(\s*["']%["']\s*\)|"""
    r"""(?:(?<![\w$./:])[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*|[)\]])\s*/\s*100(?![\d./]))"""
)

# The upstream detect-non-literal-regexp rule is a taint rule flagging ANY
# RegExp() call whose pattern derives from a function parameter, with no check
# that the resulting pattern can backtrack catastrophically. A template literal
# with no regex quantifiers in its static parts and an already-escaped
# identifier interpolation is linear in the input, so the ReDoS claim does not
# hold. Any quantifier, quantifier-looking repetition, unescaped reference,
# direct interpolation of the tainted parameter, or other rule stays reportable.
_NON_LITERAL_REGEXP_RULE = "detect-non-literal-regexp"
_REGEXP_TEMPLATE_LITERAL_PATTERN = re.compile(
    r"^\s*(?:new\s+)?RegExp\s*\(\s*`((?:[^`\\]|\\.)*)`"
)
_ESCAPED_REGEXP_IDENTIFIER_PATTERN = re.compile(
    r"^(?:escaped|sanitized)[A-Za-z0-9_$]+$", re.IGNORECASE
)
_JS_SIMPLE_TEMPLATE_ESCAPES = {
    "0": "\0",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "`": "`",
    "$": "$",
}
_JS_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

# The upstream regex rule `detect-insecure-websocket` matches every `ws://`
# token, including a scheme mentioned as a word inside human-readable
# documentation prose (for example a translated scan-category description
# saying that unencrypted `ws://` connections are not used). A real WebSocket
# URL always has an authority (or the closing quote of a scheme literal)
# immediately after `://`, so a `ws://` bounded by whitespace on both sides is
# a standalone token in prose, not an endpoint. Only that rule and only such
# a whitespace-bounded match are suppressed; real endpoint literals and every
# other rule stay reportable.
_DETECT_INSECURE_WEBSOCKET_RULE = "detect-insecure-websocket"

# The upstream avoid-pickle rule matches any `pickle.$FUNC(...)` or
# `_pickle.$FUNC(...)` call, including serialization with `dump`/`dumps`. The
# code-execution risk the rule describes is in deserializing untrusted data
# (`load`, `loads`, `Unpickler`), not in serializing trusted local data. Only
# the avoid-pickle rule and the serialization functions are suppressed.
_PICKLE_SERIALIZATION_RULE = "avoid-pickle"
_PICKLE_SERIALIZATION_FUNCTIONS = frozenset({"dump", "dumps"})

# The upstream template-translate-as-no-escape rule targets a translation
# captured with `{% trans ... as $TRANS %}` / `{% translate ... as $TRANS %}`
# and later rendered as `{{ $TRANS }}`. Its generic pattern uses `...`
# ellipses that can cross tag boundaries: an inline `{% trans "Targets" %}`
# before another tag such as `{% list_separator as sep %}` binds `$TRANS` to
# `sep` from the unrelated tag. That inline tag is autoescaped by Django and
# renders no translation variable. Only a finding whose captured `$TRANS` is
# not assigned by a `trans`/`translate ... as` tag is suppressed; genuine
# translation assignments stay reportable.
_TEMPLATE_TRANSLATE_AS_NO_ESCAPE_RULE = "template-translate-as-no-escape"
_DJANGO_TAG_PATTERN = re.compile(r"\{%(.*?)%\}", re.DOTALL)
_DJANGO_QUOTED_STRING_PATTERN = re.compile(
    r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'""", re.DOTALL
)
_DJANGO_TRANSLATION_TAG_PATTERN = re.compile(r"\A[\s+-]*(?:trans|translate)\b")
_DJANGO_AS_VARIABLE_PATTERN = re.compile(r"\bas\s+([A-Za-z_][A-Za-z0-9_]*)")

# The upstream react-dangerouslysetinnerhtml taint rule treats every function
# parameter as a source and flags any non-literal `__html` binding. A prop its
# producer already sanitized is still a parameter, so a binding such as the
# OpenSearch Dashboards table cells' `sanitizedCellValue` is reported as raw
# user input. Only a bare identifier whose name explicitly declares it as
# sanitized is suppressed; raw bindings, expressions and other rules stay
# reportable.
_REACT_DANGEROUSLY_SET_INNER_HTML_RULE = "react-dangerouslysetinnerhtml"
_SANITIZED_HTML_IDENTIFIER_PATTERN = re.compile(
    r"^(?:sanitized|sanitised)[A-Z][A-Za-z0-9_$]*$"
)

# The upstream missing-integrity rule flags any <link> or <script> whose
# external src/href lacks an integrity attribute. A <link rel="canonical">
# is a metadata hint that loads no subresource, so SRI does not apply; the
# rule simply does not exclude that link relation. Only the missing-integrity
# rule and only a <link> tag whose sole rel value is "canonical" are
# suppressed; executable/resource links and every other rule stay reportable.
_MISSING_INTEGRITY_RULE = "missing-integrity"
_LINK_TAG_PATTERN = re.compile(
    r"<link\b(?P<attributes>[^>]*)>", re.IGNORECASE | re.DOTALL
)
_HTML_ATTRIBUTE_PATTERN = re.compile(
    r"""([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?"""
)

# `scripts/check-i18n.mjs` is a repository CI check that validates i18n locale
# files changed in a pull request. The upstream path-join-resolve-traversal
# taint rule treats every function parameter as attacker-controlled input, so
# it flags the script's locale iteration, changed-file filter and recursive JSON
# listing helpers even though they only join repo-defined locale names and
# changed-file paths for read-only existence and directory checks. That is
# build-time tooling, not deployed runtime code. Only this rule inside that
# repository-root CI check script (or a checkout-prefixed absolute copy rooted
# at `<repo>_<commit>/scripts/check-i18n.mjs`) is suppressed; nested
# `scripts/check-i18n.mjs` files, application path joins and every other rule
# stay reportable.
_PATH_JOIN_RESOLVE_TRAVERSAL_RULE = "path-join-resolve-traversal"
_CI_I18N_CHECK_SCRIPT_PATH_PATTERN = re.compile(
    r"^(?:scripts/check-i18n\.mjs|(?:/[^/]+)*/[^/]+_[0-9a-fA-F]{6,40}/scripts/check-i18n\.mjs)$"
)

# The upstream Pug regex rule `template-explicit-unescape` matches
# `\w.*(!=)[^=].*` and `!{...}` in `*.pug` files. Its `!=` pattern also matches
# JavaScript's inequality operator inside embedded scripts or unbuffered code,
# which is not Pug's unescaped-output syntax. Only an infix `!=` comparison that
# is not a Pug tag/attribute unescape is suppressed; genuine Pug unescape
# findings stay reportable.
_TEMPLATE_EXPLICIT_UNESCAPE_RULE = "template-explicit-unescape"
_PUG_TAG_NAME_PATTERN = re.compile(r"\w(?:[-:\w]*\w)?")
_PUG_CLASS_ID_TOKEN_PATTERN = re.compile(r"[\w-]+")

# The upstream non-literal-import rule flags any importlib.import_module($NAME)
# whose module name is not a string literal, assuming it is attacker-controlled.
# A local step/plugin loader builds the module name from a fixed package prefix
# and the filesystem path of a local file, such as
# `f"steps.{path.parent.name}.{path.stem}"`; those path components identify a
# module shipped in the scanned repository, not user input. Only the
# non-literal-import rule, only a single-argument importlib.import_module() call
# whose argument is an f-string of dotted package literals plus the parent
# directory name and stem of one path variable, is suppressed; bare variables,
# arbitrary expressions and every other rule stay reportable.
_NON_LITERAL_IMPORT_RULE = "non-literal-import"
_MODULE_PACKAGE_PREFIX_PATTERN = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\.$"
)
_MODULE_PATH_SEPARATOR_PATTERN = re.compile(r"^(?:\.[A-Za-z_][A-Za-z0-9_]*)+\.?$|^\.$")

# The upstream Django rule `no-csrf-exempt` flags any view decorated with
# `@csrf_exempt`. A SAML Assertion Consumer Service endpoint must be
# CSRF-exempt: the identity provider POSTs a signed `SAMLResponse` without an
# authenticated session or CSRF token, and the view validates it through the
# SAML library (`process_response` and identity-provider validation). Only the
# no-csrf-exempt rule, only an ACS-named view, and only when its body processes
# and validates a SAML response are suppressed; every other CSRF-exempt view and
# every other rule stay reportable.
_NO_CSRF_EXEMPT_RULE = "no-csrf-exempt"
_SAML_ACS_FUNCTION_NAME_PATTERN = re.compile(r"(?:^|_)acs(?:_|$)", re.IGNORECASE)
_SAML_RESPONSE_PROCESSING_PATTERN = re.compile(r"\bprocess_response\s*\(")
_SAML_RESPONSE_VALIDATION_PATTERN = re.compile(
    r"\b(?:OneLogin_Saml2_Auth|SAMLResponse|_is_identity_provider_valid)\b"
)
_SAML_ACS_DEFINITION_PATTERN = re.compile(
    r"^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.MULTILINE
)

# The upstream Django rule `extends-custom-expression` flags every class that
# extends a Django expression type, regardless of whether the subclass adds any
# SQL of its own. A plain `Func` wrapper that only declares a constant SQL
# function name and an output field delegates argument handling to Django's
# standard parameterized compiler, so it is not an injection sink. Only such
# static wrappers are suppressed; classes that override `as_sql`, `template` or
# any other SQL-building behaviour stay reportable.
_EXTENDS_CUSTOM_EXPRESSION_RULE = "extends-custom-expression"
_SQL_FUNCTION_NAME_PATTERN = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
)

# The upstream `avoid-query-set-extra` rule only exempts a select mapping whose
# values are string literals. A select mapping built from named uppercase
# constant fragments plus a fixed literal ordering carries no user input.
_AVOID_QUERY_SET_EXTRA_RULE = "avoid-query-set-extra"
_NAMED_SQL_CONSTANT_PATTERN = re.compile(r"\A[A-Z][A-Z0-9_]*\Z")


# Grafana's API client generator is build-time tooling: its `commands.ts`
# executes developer-configured codegen commands with `execSync`
# (`variant.generateCommand`), where the variant comes from the hardcoded OSS /
# ENTERPRISE constants in `variants.ts`, never runtime or user input. The
# upstream detect-child-process taint rule treats every function parameter as
# attacker-controlled and flags the generator's child_process calls. Only that
# rule inside the generator's commands.ts file is suppressed; runtime
# child_process calls and every other rule stay reportable.
_DETECT_CHILD_PROCESS_RULE = "detect-child-process"
_GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH_PATTERN = re.compile(
    r"(?:^|/)packages/grafana-api-clients/src/generator/commands\.ts$"
)

# The upstream Django rule `missing-throttle-config` flags any REST_FRAMEWORK
# assignment without DEFAULT_THROTTLE_CLASSES/DEFAULT_THROTTLE_RATES. Django
# settings modules used only for CI, tests or development (`settings_ci.py`,
# `settings_test.py`, `settings_dev.py` and the equivalent prefixed or split
# layouts) are never served in production, so a missing default throttle there
# has no runtime DoS exposure. Only that rule inside a non-production settings
# module is suppressed; production settings modules and every other rule stay
# reportable.
_MISSING_THROTTLE_CONFIG_RULE = "missing-throttle-config"
_NON_PRODUCTION_DJANGO_SETTINGS_PATH_PATTERN = re.compile(
    r"(?:^|/)(?:"
    r"settings_(?:ci|dev|test|testing)\.py"
    r"|(?:ci|dev|test|testing)_settings\.py"
    r"|settings/(?:ci|dev|test|testing)\.py"
    r")$"
)

# The upstream docker-compose rule `writable-filesystem-service` flags every
# service that declares an `image` without `read_only: true`, including test,
# development and example compose fixtures that are never deployed (for
# example `docker-compose.swarm.test.yml`, `docker-compose.swarm.testbed.yml`,
# `docker-compose.swarm.dev.yml` or a compose file in a `*-example`
# directory). A writable root filesystem is expected in those local and CI
# harnesses. Only writable-filesystem-service in a non-production compose
# file is suppressed; production compose files and every other rule stay
# reportable.
_WRITABLE_FILESYSTEM_SERVICE_RULE = "writable-filesystem-service"
_COMPOSE_FILE_NAME_PATTERN = re.compile(
    r"^(?:docker[-_])?compose(?:[._-][^/]*)?\.ya?ml$", re.IGNORECASE
)
_NON_PRODUCTION_COMPOSE_MARKER_PATTERN = re.compile(
    r"(?:^|[._-])(?:dev(?:elopment)?|tests?|testing|testbed|testimage|examples?)"
    r"(?:[._-]|$)",
    re.IGNORECASE,
)
_EXAMPLE_COMPOSE_DIRECTORY_PATTERN = re.compile(
    r"(?:^|/)(?:[^/]*[-_])?examples?/", re.IGNORECASE
)

# The upstream Trail of Bits Go rule `iterate-over-empty-map` flags a map
# initialized empty and then iterated with `range`, unless it sees a direct
# index write, increment, decrement or Unmarshal into the map. Go maps are
# reference values: passing the map to a helper function (for example
# `flattenSetting(settings, "", tree)`) lets the callee populate it, so the
# map is not statically empty at the range loop. Only this rule, and only when
# the captured map variable is passed as an argument to a non-builtin function
# call between its empty initialization and the range loop (and not through a
# deferred or goroutine call), is suppressed.
_ITERATE_OVER_EMPTY_MAP_RULE = "iterate-over-empty-map"
_GO_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_GO_NON_CALL_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "for",
        "range",
        "switch",
        "select",
        "return",
        "func",
        "defer",
        "go",
        "var",
        "const",
        "type",
        "struct",
        "interface",
        "map",
        "chan",
    }
)
_GO_NON_MUTATING_MAP_CALLS = frozenset(
    {"delete", "len", "cap", "clear", "print", "println"}
)
_GO_CALL_START_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_$])"
    r"([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*\("
)
_GO_DEFERRED_OR_CONCURRENT_CALL_PATTERN = re.compile(r"\b(?:defer|go)\s+$")
_GO_ASSIGNMENT_OPERATOR_PATTERN = re.compile(r"(?<![:=!<>+\-*/%&|^])(?::=|=)(?!=)")
_GO_LEADING_STATEMENT_KEYWORDS_PATTERN = re.compile(
    r"^(?:(?:if|else|for|switch|case|select|default|go|defer|var|const)\b\s*)+"
)

# The upstream Django rule `direct-use-of-httpresponse` flags every
# HttpResponse-family construction with a non-literal content argument as a
# reflected-XSS sink. A 400 Bad Request response built from an f-string that
# interpolates only a caught exception variable inside a literal error message
# (for example `HttpResponseBadRequest(f"Missing file in request: {exc}")`)
# reports a local error condition, not attacker-controlled HTML. Only that
# rule, only `HttpResponseBadRequest`, and only an f-string with literal text
# whose sole interpolations are bare exception variables are suppressed; other
# response classes, user-data interpolations and every other rule stay
# reportable.
_DIRECT_USE_OF_HTTPRESPONSE_RULE = "direct-use-of-httpresponse"
_HTTP_RESPONSE_BAD_REQUEST_NAME = "HttpResponseBadRequest"

# The upstream SQLAlchemy performance rule `len-all-count` matches
# `len($X.all())` and only advises using `QUERY.count()` to send fewer rows to
# the client. Its own message and metadata describe a performance improvement;
# there is no attacker-controlled input or security consequence. Only the
# len-all-count rule is suppressed; every other rule stays reportable.
_LEN_ALL_COUNT_RULE = "len-all-count"

# The upstream express rule `raw-html-format` flags template-literal HTML when
# request data reaches it, and its sanitizer allowlist only recognizes function
# names matching `valid|sanitiz`. A common HTML escaper such as `escapeHtml` is
# therefore treated as unsanitized even when every user-supplied interpolation
# is escaped. Only raw-html-format template-literal sinks whose interpolations
# are all `escapeHtml(...)` calls or numeric ID/counter fields and null-checked
# conditionals, with at least one `escapeHtml(...)` call, are suppressed; raw
# user-data interpolations, concatenation, util.format() and every other rule
# stay reportable.
_RAW_HTML_FORMAT_RULE = "raw-html-format"
_RAW_HTML_ESCAPE_FUNCTION = "escapeHtml"
_RAW_HTML_SAFE_NUMERIC_FIELDS = frozenset(
    {
        "id",
        "ids",
        "answered",
        "total",
        "count",
        "index",
        "length",
        "compliance",
    }
)
_RAW_HTML_TAINT_SOURCE_IDENTIFIERS = frozenset(
    {"req", "request", "query", "body", "params", "cookies", "headers"}
)
_JS_PROPERTY_CHAIN_PATTERN = re.compile(
    r"^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)+$"
)
_JS_NUMBER_LITERAL_PATTERN = re.compile(r"^(?:\d+(?:\.\d+)?|\.\d+)$")
_JS_NULL_COMPARISON_PATTERN = re.compile(
    r"^(?P<property>.+?)\s*(?:===|==|!==|!=)\s*(?:null|undefined)$"
)
_JS_REVERSED_NULL_COMPARISON_PATTERN = re.compile(
    r"^(?:null|undefined)\s*(?:===|==|!==|!=)\s*(?P<property>.+?)$"
)


RISK_RATING_MAPPING = {
    "UNKNOWN": vulnerability_mixin.RiskRating.POTENTIALLY,
    "LOW": vulnerability_mixin.RiskRating.LOW,
    "MEDIUM": vulnerability_mixin.RiskRating.MEDIUM,
    "HIGH": vulnerability_mixin.RiskRating.HIGH,
}

logger = logging.getLogger(__name__)


def construct_repository_asset_directory_name(
    repository_url: str, commit_hash: str
) -> str:
    """Construct the repository extraction directory name used in multi-asset scans.

    Args:
        repository_url: URL of the repository asset.
        commit_hash: Commit hash checked out for the repository asset.

    Returns:
        Directory name composed from the repository name and commit hash.
    """
    parsed_url: parse.ParseResult = parse.urlparse(repository_url)
    repository_name: str = os.path.basename(parsed_url.path.rstrip("/"))
    if repository_name.endswith(".git") is True:
        repository_name = repository_name[: -len(".git")]
    return f"{repository_name}_{commit_hash}"


def construct_repository_archive_asset_directory_name(content_url: str) -> str:
    """Construct the archive extraction directory name from its uploaded content URL.

    Repository archive uploads are expected to follow the GCS upload shape
    `.../uploads/<uuid>`. The upload UUID immediately after the `uploads`
    segment is returned and used as the extraction directory name.

    Args:
        content_url: URL of the uploaded repository archive.

    Returns:
        The upload UUID segment immediately after `uploads`.

    Raises:
        ValueError: If `content_url` does not contain an `uploads/<uuid>`
            segment, since any deviation from the expected upload shape must
            surface rather than silently scan an ambiguous directory.
    """
    parsed_url: parse.ParseResult = parse.urlparse(content_url)
    path_segments: list[str] = [
        segment for segment in parsed_url.path.split("/") if len(segment) > 0
    ]
    try:
        uploads_index: int = path_segments.index("uploads")
    except ValueError:
        raise ValueError(
            f"Repository archive content_url has no `uploads` segment: {content_url!r}"
        )

    if uploads_index + 1 >= len(path_segments):
        raise ValueError(
            f"Repository archive content_url has no upload id after `uploads`: "
            f"{content_url!r}"
        )
    return path_segments[uploads_index + 1]


def should_exclude_path(
    path: str | None, exclude_path_regexes: list[str] | None
) -> bool:
    """Report whether a file path matches one of the exclusion regex patterns.

    Args:
        path: The file path reported in the message, or None.
        exclude_path_regexes: List of regex patterns to match against the path.

    Returns:
        True if the path matches at least one pattern and should be skipped,
        False otherwise.
    """
    if path is None or exclude_path_regexes is None or len(exclude_path_regexes) == 0:
        return False
    for pattern in exclude_path_regexes:
        try:
            matched = re.search(pattern, path)
        except re.error as e:
            logger.warning("Invalid exclude_path_regexes regex %r: %s", pattern, e)
            continue
        if matched is not None:
            logger.info(
                "Skipping file %s: path matches exclude pattern %r.", path, pattern
            )
            return True
    return False


@dataclasses.dataclass
class Vulnerability:
    """Vulnerability dataclass to pass to the emit method."""

    entry: kb.Entry
    technical_detail: str
    risk_rating: vulnerability_mixin.RiskRating
    vuln_dna: str
    vulnerability_location: vulnerability_mixin.VulnerabilityLocation | None = None


def _matched_source(
    vulnerability: dict[str, Any], *, allow_multiline: bool = False
) -> str | None:
    """Read the exact UTF-8 byte span matched by the finding.

    Only a single-line span is accepted unless ``allow_multiline`` is set;
    ambiguous, malformed or missing bounds return None so findings stay
    reportable.
    """
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return None
    lines = extra.get("lines")
    start = vulnerability.get("start")
    end = vulnerability.get("end")
    if (
        not isinstance(lines, str)
        or not isinstance(start, dict)
        or not isinstance(end, dict)
        or not isinstance(start.get("line"), int)
        or not isinstance(start.get("col"), int)
        or not isinstance(end.get("line"), int)
        or not isinstance(end.get("col"), int)
    ):
        return None
    start_line = start["line"]
    start_col = start["col"]
    end_line = end["line"]
    end_col = end["col"]
    if start_line < 1 or end_line < start_line or start_col < 1 or end_col < 1:
        return None
    if allow_multiline is False and end_line != start_line:
        return None
    source_lines = lines.splitlines(keepends=True)
    line_count = end_line - start_line + 1
    if len(source_lines) != line_count:
        return None
    encoded_lines = [line.encode("utf-8") for line in source_lines]
    if line_count == 1:
        if end_col <= start_col:
            return None
        source_line = encoded_lines[0]
        if end_col > len(source_line) + 1:
            return None
        span = source_line[start_col - 1 : end_col - 1]
    else:
        first_line = encoded_lines[0]
        last_line = encoded_lines[-1]
        if start_col > len(first_line) + 1 or end_col > len(last_line) + 1:
            return None
        span = (
            first_line[start_col - 1 :]
            + b"".join(encoded_lines[1:-1])
            + last_line[: end_col - 1]
        )
    try:
        return span.decode("utf-8")
    except UnicodeDecodeError:
        return None


def construct_technical_detail(vulnerability: dict[str, Any], path: str) -> str:
    """Constructs a technical detail paragraph from a Semgrep vulnerability json output.

    Args:
        vulnerability: Semgrep json output of a given vulnerability.
        path: Analyzed file path

    Returns:
        Technical detail paragraph.
    """
    check_id = vulnerability.get("check_id")
    line = vulnerability.get("start", {}).get("line", "N/A")
    col = vulnerability.get("start", {}).get("col", "N/A")
    message = vulnerability["extra"].get("message", "N/A")
    path = path or vulnerability.get("path", "N/A")
    lines = vulnerability["extra"].get("lines", "").strip()[:LINE_SIZE_MAX]
    technology = vulnerability["extra"].get("metadata", {}).get("technology", [""])[0]
    title = construct_vulnerability_title(check_id)

    technical_detail = f"""{title}: {message}
    
The issue was detected in `{path}`, line `{line}`, column `{col}`, below is a code snippet from the vulnerable code
```{technology}
{lines}
```"""

    return technical_detail


def construct_vulnerability_title(check_id: str | None) -> str:
    """Constructs a vulnerability title from Semgrep vulnerability check id.

    Args:
        check_id: Semgrep vulnerability check id.

    Returns:
        vulnerability title.
    """
    if check_id is None:
        raise ValueError("Check ID is not defined")
    return check_id.split(".")[-1].replace("-", " ").title()


def filter_description(description: str) -> str:
    description = re.sub(
        r"RegExp\(\) called with a (.*) function argument",
        "RegExp() called with a function argument",
        description,
    )
    return description


def _sort_dict(dictionary: dict[str, Any] | list[Any]) -> dict[str, Any] | list[Any]:
    """Recursively sort dictionary keys and lists within.
    Args:
        dictionary: The dictionary to sort.
    Returns:
        A sorted dictionary or list.
    """
    if isinstance(dictionary, dict):
        return {k: _sort_dict(v) for k, v in sorted(dictionary.items())}
    if isinstance(dictionary, list):
        return sorted(
            dictionary,
            key=lambda x: (
                json.dumps(x, sort_keys=True) if isinstance(x, dict) else str(x)
            ),
        )
    return dictionary


def _compute_vulnerability_dna(
    title: str,
    lines: str,
    vulnerability_location: vulnerability_mixin.VulnerabilityLocation | None,
) -> str:
    """Compute a deterministic, debuggable DNA representation for a vulnerability.
    Args:
        title: Generate KB title.
        lines: the lines where the vulnerability was detected.
        vulnerability_location: the computed vulnerability location.
    Returns:
        A deterministic JSON representation of the vulnerability DNA.
    """
    dna_data: dict[str, Any] = {
        "title": title,
        "lines": lines,
    }

    if vulnerability_location is not None:
        location_dict: dict[str, Any] = vulnerability_location.to_dict()
        if "repository" in location_dict:
            location_dict = {
                **location_dict,
                "repository": {
                    k: v
                    for k, v in location_dict["repository"].items()
                    if k != "commit_hash"
                },
            }
        sorted_location_dict = _sort_dict(location_dict)
        dna_data["location"] = sorted_location_dict

    return json.dumps(dna_data, sort_keys=True)


def _get_code_location(vulnerability: dict[str, Any]) -> str | None:
    """Return the first matched line, trimmed, which points at the code of the finding in its file."""
    lines = vulnerability.get("extra", {}).get("lines")
    if not isinstance(lines, str):
        return None
    first_line = next(iter(lines.strip().splitlines()), "").strip()[:LINE_SIZE_MAX]
    return first_line if first_line != "" else None


def _prepare_vulnerability_location(
    file_path: str,
    code_location: str | None = None,
    package_name: str | None = None,
    bundle_id: str | None = None,
    harmony_bundle_name: str | None = None,
    repository_url: str | None = None,
    commit_hash: str | None = None,
    provider: str | None = None,
    archive_content_url: str | None = None,
) -> vulnerability_mixin.VulnerabilityLocation | None:
    """Prepare a `VulnerabilityLocation` with store asset, file path and code location metadata."""
    if (
        bundle_id is None
        and package_name is None
        and harmony_bundle_name is None
        and repository_url is None
        and archive_content_url is None
    ):
        return None
    asset: os_asset.Asset | None = None
    if bundle_id is not None:
        asset = ios_store.IOSStore(bundle_id=bundle_id)
    if package_name is not None:
        asset = android_store.AndroidStore(package_name=package_name)
    if harmony_bundle_name is not None:
        asset = harmonyos_store.HarmonyOSStore(bundle_name=harmony_bundle_name)
    if repository_url is not None:
        asset = repository_asset.Repository(
            repository_url=repository_url,
            commit_hash=commit_hash or "",
            provider=provider or "GIT",
        )
    if archive_content_url is not None:
        asset = repository_archive_asset.RepositoryArchive(
            content_url=archive_content_url
        )

    metadata = [
        vulnerability_mixin.VulnerabilityLocationMetadata(
            metadata_type=vulnerability_mixin.MetadataType.FILE_PATH,
            value=file_path,
        )
    ]
    if code_location is not None:
        metadata.append(
            vulnerability_mixin.VulnerabilityLocationMetadata(
                metadata_type=vulnerability_mixin.MetadataType.CODE_LOCATION,
                value=code_location,
            )
        )
    return vulnerability_mixin.VulnerabilityLocation(asset=asset, metadata=metadata)


def is_scoped_message_handler_insufficient_postmessage_origin_validation(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress only the complete known Nimbus boolean mute handler.

    Any additional statement or expression, including a call through an unknown
    helper, falls outside this allowlist and keeps the original finding.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _INSUFFICIENT_POSTMESSAGE_ORIGIN_VALIDATION_RULE
    ):
        return False
    lines = vulnerability.get("extra", {}).get("lines")
    if lines is None:
        return False
    return _SCOPED_SDK_MUTE_HANDLER_PATTERN.fullmatch(lines.strip()) is not None


def is_telemetry_listener_insufficient_postmessage_origin_validation(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a message listener that only appends message data to an in-memory array.

    The Amazon DTBiOSSDK telemetry handler reads a message's own ``apsOmsdkLog`` field
    (guarded by ``e.data.hasOwnProperty(...)``) and pushes it into the in-memory
    ``window.apsOmsdkLogs`` array. No DOM, navigation or eval sink is reached, so the
    missing origin check is not exploitable. A handler that also writes message data into
    a dangerous sink is still reported.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _INSUFFICIENT_POSTMESSAGE_ORIGIN_VALIDATION_RULE
    ):
        return False
    lines = vulnerability.get("extra", {}).get("lines")
    if lines is None:
        return False
    lines = str(lines)
    if _MESSAGE_TELEMETRY_LISTENER_PATTERN.search(lines) is None:
        return False
    if _MESSAGE_TELEMETRY_PUSH_PATTERN.search(lines) is None:
        return False
    return _MESSAGE_TELEMETRY_SINK_PATTERN.search(lines) is None


def is_close_iframe_handler_insufficient_postmessage_origin_validation(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a message listener that only hides an element on a fixed command.

    The flagged handler reacts to a single fixed command - a string-literal
    comparison of the message data, such as ``event.data === "CLOSE_IFRAME"`` -
    and only toggles an element's visibility with a ``style.display`` assignment
    (for example hiding an iframe). No message data reaches a DOM, navigation or
    eval sink, so the missing origin check is not exploitable. A handler that
    also flows message data into a dangerous sink is still reported.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _INSUFFICIENT_POSTMESSAGE_ORIGIN_VALIDATION_RULE
    ):
        return False
    lines = vulnerability.get("extra", {}).get("lines")
    if lines is None:
        return False
    lines = str(lines)
    listener = _MESSAGE_LISTENER_PATTERN.search(lines)
    if listener is None:
        return False
    event_name = listener.group("wrapped") or listener.group("bare")
    if _MESSAGE_TELEMETRY_SINK_PATTERN.search(lines) is not None:
        return False
    for guard in _MESSAGE_CONSTANT_COMMAND_GUARD_PATTERN.finditer(
        lines, listener.end()
    ):
        if (guard.group("left") or guard.group("right")) != event_name:
            continue
        branch_end = lines.find("}", guard.end())
        if branch_end < 0:
            continue
        if (
            _MESSAGE_STYLE_DISPLAY_PATTERN.search(lines, guard.end(), branch_end)
            is not None
        ):
            return True
    return False


def is_constant_payload_wildcard_postmessage(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a wildcard postMessage whose payload is a constant string literal.

    The upstream rule flags any postMessage sent to the `"*"` target origin,
    regardless of what is sent. A quoted string-literal message (for example the
    bundled CleverTap handshake ``i.postMessage("ready", "*")``) is static code
    compiled into the bundle, so sending it to every origin discloses nothing. A
    dynamic payload (a variable, an expression, ``JSON.stringify(...)`` or an
    object literal), a transfer list, or ambiguous source bounds stay reported.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _WILDCARD_POSTMESSAGE_RULE
    ):
        return False
    source = _matched_source(vulnerability)
    if source is None:
        return False
    return _CONSTANT_POSTMESSAGE_PATTERN.fullmatch(source) is not None


def _logger_credential_format_string(vulnerability: dict[str, Any]) -> str:
    """Extract the format string logged by a python-logger-credential-disclosure finding.

    The upstream rule captures the first argument of the logger call in the
    `$FORMAT_STRING` metavariable. When the metavariable is missing (for example
    with an older engine), fall back to the first quoted string carrying a
    `%s`/`%d` placeholder in the matched lines.

    Args:
        vulnerability: Semgrep json output of a given vulnerability.

    Returns:
        The logged format string, or the matched lines when none is found.
    """
    metavars = vulnerability.get("extra", {}).get("metavars", {})
    content = str(metavars.get("$FORMAT_STRING", {}).get("abstract_content", ""))
    if len(content) >= 2 and content[0] == content[-1] and content[0] in ("'", '"'):
        content = content[1:-1]
    if len(content) > 0:
        return content
    lines = str(vulnerability.get("extra", {}).get("lines", ""))
    match = _LOGGER_CREDENTIAL_FORMAT_STRING_PATTERN.search(lines)
    if match is not None:
        return str(match.group(2))
    return lines


def is_embedded_keyword_logger_credential_disclosure(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress the known token_url_missing event when no credential is named.

    Unknown compound/plural labels remain reportable: a word boundary alone
    cannot distinguish credential names from non-secret event identifiers.
    """
    if (
        vulnerability.get("check_id", "").split(".")[-1]
        != _LOGGER_CREDENTIAL_DISCLOSURE_RULE
    ):
        return False
    format_string = _logger_credential_format_string(vulnerability)
    remaining = re.sub(r"\btoken_url_missing\b", "", format_string, flags=re.IGNORECASE)
    if remaining == format_string:
        return False
    return not any(
        re.search(keyword, remaining, re.IGNORECASE) is not None
        for keyword in _LOGGER_CREDENTIAL_KEYWORDS
    )


def _parse_logger_call(lines: str) -> ast.Call | None:
    try:
        module = ast.parse(textwrap.dedent(lines).strip())
    except (SyntaxError, ValueError):
        return None
    if len(module.body) != 1:
        return None
    statement = module.body[0]
    if not isinstance(statement, ast.Expr):
        return None
    call = statement.value
    if not isinstance(call, ast.Call):
        return None
    return call


def _logger_credential_call_details(
    vulnerability: dict[str, Any],
) -> tuple[str, list[ast.expr]] | None:
    lines = vulnerability.get("extra", {}).get("lines")
    if not isinstance(lines, str):
        return None
    call = _parse_logger_call(lines)
    if call is None or len(call.keywords) > 0 or len(call.args) == 0:
        return None
    format_argument = call.args[0]
    if not isinstance(format_argument, ast.Constant) or not isinstance(
        format_argument.value, str
    ):
        return None
    return format_argument.value, call.args[1:]


def _is_logger_identifier_argument(expression: ast.expr) -> bool:
    if isinstance(expression, ast.Constant):
        return (
            isinstance(expression.value, (int, float, bool)) or expression.value is None
        )
    if isinstance(expression, ast.Name):
        name = expression.id.lower()
    elif isinstance(expression, ast.Attribute):
        name = expression.attr.lower()
    else:
        return False
    return name in {"id", "ids", "pk"} or name.endswith(("_id", "_ids", "_pk"))


def _is_logger_exception_argument(expression: ast.expr) -> bool:
    return (
        isinstance(expression, ast.Name)
        and expression.id.lower() in _EXCEPTION_VARIABLE_NAMES
    )


def is_non_secret_logger_credential_disclosure(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress logger-credential findings that only interpolate non-secret values.

    The upstream rule inspects only the format string, so a message naming a
    credential keyword with a ``%s`` placeholder is reported regardless of the
    logged values. Two verified false-positive shapes are suppressed: an
    identifier log (the message names an ID and every interpolated value is a
    numeric constant or an ID reference such as ``credential.id``), and a
    credential event that logs only an exception variable (for example
    ``"Access token refused: %s", e``). A credential-like value, string
    literal, mixed arguments, a call that cannot be parsed or any other rule
    keeps the finding.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _LOGGER_CREDENTIAL_DISCLOSURE_RULE
    ):
        return False
    details = _logger_credential_call_details(vulnerability)
    if details is None:
        return False
    format_string, arguments = details
    if len(arguments) == 0:
        return False
    if _LOGGER_CREDENTIAL_ID_FORMAT_PATTERN.search(format_string) is not None and all(
        _is_logger_identifier_argument(argument) for argument in arguments
    ):
        return True
    return _LOGGER_CREDENTIAL_EVENT_FORMAT_PATTERN.search(
        format_string
    ) is not None and all(
        _is_logger_exception_argument(argument) for argument in arguments
    )


def is_browser_console_log_unsafe_format_string(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress an unsafe-formatstring finding whose sink is a browser console.* call.

    The upstream rule flags string concatenation handed to ``console.$LOG(...)`` with
    an extra argument, on the premise that an injected format specifier forges the log
    message. In client-side JavaScript (for example a bundled Cordova plugin) this only
    alters cosmetic console output, so the premise does not translate to a security
    issue. The server-side ``util.format`` sink stays reported.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _UNSAFE_FORMAT_STRING_RULE
    ):
        return False
    source = _matched_source(vulnerability)
    if source is None:
        return False
    return _CONSOLE_LOG_CALL_PATTERN.match(source.lstrip()) is not None


def is_ci_workflow_path_finding(vulnerability: dict[str, Any]) -> bool:
    """Suppress the confirmed Express SQL snippet false positive in workflow files.

    A workflow path alone does not establish a false positive. Preserve all other
    rules, including GitHub Actions security rules and hardcoded-secret findings.
    """
    rule = str(vulnerability.get("check_id", "")).split(".")[-1]
    if rule != _CI_EMBEDDED_SOURCE_FP_RULE:
        return False
    path = str(vulnerability.get("path", ""))
    return _CI_WORKFLOW_PATH_PATTERN.search(path) is not None


def is_maintainer_controlled_context_run_shell_injection(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a run-shell-injection finding that only interpolates github.base_ref.

    The upstream GitHub Actions injection rule flags every listed ``github``
    context interpolated in a ``run:`` step, without distinguishing
    maintainer-controlled values from attacker-controlled ones. ``github.base_ref``
    is the pull request's target branch in the base repository, selected by the
    repository maintainers rather than the pull-request author. Only a run step
    in which every interpolation is ``github.base_ref`` is suppressed; any
    ``github.head_ref``, ``github.event.*``, ``inputs.*`` or other expression
    keeps the finding reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _RUN_SHELL_INJECTION_RULE
    ):
        return False
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return False
    metavars = extra.get("metavars")
    if not isinstance(metavars, dict):
        return False
    shell = metavars.get("$SHELL")
    if not isinstance(shell, dict):
        return False
    shell_content = shell.get("abstract_content")
    if not isinstance(shell_content, str):
        return False
    expressions = [
        match.group("expression").strip()
        for match in _GITHUB_EXPRESSION_PATTERN.finditer(shell_content)
    ]
    if len(expressions) == 0:
        return False
    return all(
        expression in _MAINTAINER_CONTROLLED_GITHUB_CONTEXTS
        for expression in expressions
    )


def is_nashorn_engine_resource_eval_detected(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress an eval-detected finding inside the JDK Nashorn engine resources.

    The upstream rule flags every non-constant eval(...) call, and the JDK's
    Nashorn engine ships its own JavaScript parser as a bundled resource file
    under `org/openjdk/nashorn/internal/runtime/resources/`. That is framework
    code shipped with the runtime, never application-controlled logic, so an
    eval there is not a code-injection sink. Only the eval-detected rule is
    suppressed, and only inside the Nashorn engine resource path.
    """
    if str(vulnerability.get("check_id", "")).split(".")[-1] != _EVAL_DETECTED_RULE:
        return False
    return _NASHORN_ENGINE_RESOURCE_PATH_PATTERN.search(path) is not None


def is_ci_i18n_check_script_path_join_traversal(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress path-join-resolve-traversal findings in the CI i18n check script.

    ``scripts/check-i18n.mjs`` is a build-time CI check that validates locale
    files and Vue translation keys from changed-file paths. The upstream rule
    treats every function parameter as attacker-controlled input and flags its
    internal joins, although they operate on repo-defined locale names for
    read-only existence and directory checks. Only the
    path-join-resolve-traversal rule inside that CI check script is suppressed;
    application path joins and every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _PATH_JOIN_RESOLVE_TRAVERSAL_RULE
    ):
        return False
    return _CI_I18N_CHECK_SCRIPT_PATH_PATTERN.search(path) is not None


def is_google_play_services_object_deserialization(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress an object-deserialization finding inside bundled Google Play Services.

    The upstream rule flags every ``new ObjectInputStream(...)`` call without
    requiring an untrusted input source. Google Play Services ships its own
    bundled classes under ``com/google/android/gms/`` that deserialize internal
    Base64-encoded data structures; that is vendor library code, not application
    logic. Only the object-deserialization rule is suppressed inside the GMS
    package path; application deserialization and every other rule stay
    reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _OBJECT_DESERIALIZATION_RULE
    ):
        return False
    return _GOOGLE_PLAY_SERVICES_PATH_PATTERN.search(path) is not None


def is_unit_test_file_unknown_value_with_script_tag(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress an unknown-value-with-script-tag finding in a unit-test file.

    The upstream rule is a heuristic that flags a variable assigned from a
    function call and later used in a string containing ``<script>``. In a
    JavaScript/TypeScript unit-test file (``*.test.*``/``*.spec.*`` or a file
    under ``__tests__/``) that value is test fixture data, not runtime code
    reachable with attacker-controlled input. Only the
    unknown-value-with-script-tag rule inside such a test path is suppressed;
    runtime code and every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _UNKNOWN_VALUE_WITH_SCRIPT_TAG_RULE
    ):
        return False
    return _JAVASCRIPT_TEST_FILE_PATH_PATTERN.search(path) is not None


def is_example_or_test_script_unverified_ssl_context(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress an unverified-ssl-context finding in an example or test script.

    The upstream rule matches every ``ssl._create_unverified_context(...)``
    call and assignment, including in local example and test scripts that are
    not part of the shipped service's runtime connections. Disabling
    certificate verification in such a script does not affect production
    traffic. Only the unverified-ssl-context rule inside a Python example or
    test path is suppressed; production code and every other rule stay
    reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _UNVERIFIED_SSL_CONTEXT_RULE
    ):
        return False
    return _PYTHON_TEST_OR_EXAMPLE_PATH_PATTERN.search(path) is not None


def is_example_directory_detected_private_key(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress a detected-private-key finding on a key file in an example directory.

    The upstream detected-private-key rule matches any PEM private-key block
    with sufficient entropy regardless of where the file lives. A generated
    example or fixture key file committed under an ``examples/`` tree is a
    throwaway local credential, not an application secret. The path alone is
    not enough: only the detected-private-key rule on key-material files
    (``.key``, ``.pem``, ``.p12``, ``.pfx``, ``.jks``) or explicitly sample-named
    keys inside an example directory is suppressed. Example config or script
    files that merely embed a PEM block, production paths, lookalike
    directories and every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _DETECTED_PRIVATE_KEY_RULE
    ):
        return False
    if _EXAMPLE_DIRECTORY_PATH_PATTERN.search(path) is None:
        return False
    filename = path.rsplit("/", 1)[-1].lower()
    return filename.endswith(_PRIVATE_KEY_MATERIAL_SUFFIXES) or (
        _SAMPLE_KEY_NAME_PATTERN.search(filename) is not None
    )


def is_example_directory_no_new_privileges(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress a no-new-privileges finding in an example/reference compose fixture.

    The upstream rule flags every Docker Compose service without
    ``security_opt: [no-new-privileges:true]``, without distinguishing deployed
    service definitions from example/reference fixtures. A compose file under an
    example directory (``example/``, ``examples/``, or a ``*-example`` fixture
    segment such as ``infra/rabbitmq-cluster-example/``) is a local reference,
    not a deployment, so the hardening requirement does not apply. Only the
    no-new-privileges rule inside such an example directory is suppressed;
    production compose deployments, lookalike directories and every other rule
    stay reportable.
    """
    if str(vulnerability.get("check_id", "")).split(".")[-1] != _NO_NEW_PRIVILEGES_RULE:
        return False
    return _EXAMPLE_FIXTURE_DIRECTORY_PATH_PATTERN.search(path) is not None


def is_firebase_iid_weak_rsa(vulnerability: dict[str, Any], path: str) -> bool:
    """Suppress a weak-rsa finding inside the bundled Firebase IID SDK.

    The upstream rule flags any RSA KeyPairGenerator initialized below 3072
    bits, and the firebase-iid SDK bundled inside apps creates its own
    2048-bit pair for device-token registration under
    `com/google/firebase/iid/`. That is vendor SDK code, not application
    logic, so the finding misattributes a bundled library to the app. Only
    the weak-rsa rule is suppressed, and only inside the Firebase IID
    package path; application RSA key generation and every other rule stay
    reportable.
    """
    if str(vulnerability.get("check_id", "")).split(".")[-1] != _WEAK_RSA_RULE:
        return False
    return _FIREBASE_IID_SDK_PATH_PATTERN.search(path) is not None


def _stat_permission_value(expression: ast.expr) -> int | None:
    """Resolve a static bitwise-or expression of ``stat`` permission constants."""
    if isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.BitOr):
        left = _stat_permission_value(expression.left)
        if left is None:
            return None
        right = _stat_permission_value(expression.right)
        if right is None:
            return None
        return left | right
    if isinstance(expression, ast.Attribute):
        module = expression.value
        if (
            isinstance(module, ast.Name)
            and module.id == "stat"
            and expression.attr in _STAT_PERMISSION_BITS
        ):
            return _STAT_PERMISSION_BITS[expression.attr]
        return None
    if isinstance(expression, ast.Constant):
        value = expression.value
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        return None
    return None


def is_standard_executable_permissions_insecure_file_permissions(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress an insecure-file-permissions finding for the standard 0755 mode.

    The upstream rule flags any group or other execute bit, including the
    conventional ``0755`` of an executable script or shim. Its suggested
    ``0644`` is equally world-readable, so for a file meant to be executed the
    only difference is the execute bit it needs and no secret is exposed. Only
    a mode expression that resolves to exactly ``0755`` (no group/other write
    and no setuid/setgid/sticky bit) is suppressed; more permissive modes such
    as ``0777``, ``0775`` or ``04755`` and dynamic expressions stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _INSECURE_FILE_PERMISSIONS_RULE
    ):
        return False
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return False
    metavars = extra.get("metavars")
    if not isinstance(metavars, dict):
        return False
    mode = metavars.get("$BITS")
    if not isinstance(mode, dict):
        return False
    expression = mode.get("abstract_content")
    if not isinstance(expression, str) or expression.strip() == "":
        return False
    try:
        parsed = ast.parse(f"({expression})", mode="eval")
        return _stat_permission_value(parsed.body) == _STANDARD_EXECUTABLE_FILE_MODE
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False


def is_percent_formatting_incomplete_sanitization(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a `%` replace used only to parse a numeric percentage.

    The upstream rule flags every one-shot `.replace($CHAR, ...)` and cannot
    tell output escaping from value parsing. Stripping a percent sign before
    parseFloat/parseInt/Number or dividing by 100 is numeric formatting, not
    sanitization. Only the incomplete-sanitization rule, only a `%` replacement
    with an empty replacement string, and only in a numeric parse context are
    suppressed. Escaping replacements, other metacharacters and other rules stay
    reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _INCOMPLETE_SANITIZATION_RULE
    ):
        return False
    extra = vulnerability.get("extra", {})
    lines = extra.get("lines")
    if not isinstance(lines, str):
        return False
    metavars = extra.get("metavars", {})
    replaced_char = ""
    if isinstance(metavars, dict):
        char_metavar = metavars.get("$CHAR")
        if isinstance(char_metavar, dict):
            replaced_char = str(char_metavar.get("abstract_content", ""))
    if replaced_char != "" and "%" not in replaced_char:
        return False
    source = _matched_source(vulnerability)
    if source is None:
        return False
    if _PERCENT_STRIP_REPLACE_PATTERN.search(source) is None:
        return False
    return _PERCENT_NUMERIC_CONTEXT_PATTERN.search(lines) is not None


def _decode_template_literal_escape(
    template: str, index: int
) -> tuple[str, int] | None:
    """Decode the JS template-literal escape starting at ``template[index]``."""
    if index + 1 >= len(template):
        return None
    escaped = template[index + 1]
    if escaped in ("\n", "\r", "\u2028", "\u2029"):
        next_index = index + 2
        if (
            escaped == "\r"
            and next_index < len(template)
            and template[next_index] == "\n"
        ):
            next_index += 1
        return "", next_index
    simple = _JS_SIMPLE_TEMPLATE_ESCAPES.get(escaped)
    if simple is not None:
        return simple, index + 2
    if escaped == "x":
        digits = template[index + 2 : index + 4]
        if len(digits) == 2 and all(char in _JS_HEX_DIGITS for char in digits):
            return chr(int(digits, 16)), index + 4
    if escaped == "u":
        if index + 2 < len(template) and template[index + 2] == "{":
            closing = template.find("}", index + 3)
            if closing != -1:
                digits = template[index + 3 : closing]
                if (
                    0 < len(digits) <= 6
                    and all(char in _JS_HEX_DIGITS for char in digits)
                    and int(digits, 16) <= 0x10FFFF
                ):
                    return chr(int(digits, 16)), closing + 1
        else:
            digits = template[index + 2 : index + 6]
            if len(digits) == 4 and all(char in _JS_HEX_DIGITS for char in digits):
                return chr(int(digits, 16)), index + 6
    # Every other escaped character is a NonEscapeCharacter: the backslash is
    # dropped and the character itself is kept, matching JS template evaluation.
    return escaped, index + 2


def _split_regexp_template_literal(template: str) -> tuple[str, list[str]] | None:
    """Decode a JS template literal into its static text and expressions.

    Interpolations are replaced with ``a`` in the static text so adjacency with
    static regex tokens is preserved. Returns None for malformed interpolations
    or escapes.
    """
    static_parts: list[str] = []
    placeholders: list[str] = []
    current: list[str] = []
    index = 0
    while index < len(template):
        char = template[index]
        if char == "\\":
            decoded = _decode_template_literal_escape(template, index)
            if decoded is None:
                return None
            text, index = decoded
            current.append(text)
            continue
        if char == "$" and index + 1 < len(template) and template[index + 1] == "{":
            closing = template.find("}", index + 2)
            if closing == -1 or "{" in template[index + 2 : closing]:
                return None
            placeholders.append(template[index + 2 : closing])
            static_parts.append("".join(current))
            static_parts.append("a")
            current = []
            index = closing + 1
            continue
        current.append(char)
        index += 1
    static_parts.append("".join(current))
    return "".join(static_parts), placeholders


def _regex_static_template_has_quantifier(pattern: str) -> bool:
    """Return True when a static regex fragment carries a quantifier or repetition."""
    in_character_class = False
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if in_character_class is True:
            if char == "]":
                in_character_class = False
            index += 1
            continue
        if char == "[":
            in_character_class = True
        elif char in ("*", "+", "{") or (
            char == "?" and (index == 0 or pattern[index - 1] != "(")
        ):
            return True
        index += 1
    return in_character_class


def is_escaped_template_literal_detect_non_literal_regexp(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a detect-non-literal-regexp finding for a safe template literal.

    The upstream taint rule flags every RegExp() call whose pattern derives from
    a function parameter, without checking whether the built pattern can
    backtrack catastrophically. Suppress only when the matched call takes a
    template literal whose static parts contain no regex quantifiers or
    repetition, and whose interpolations are already-escaped identifiers (not the
    tainted parameter itself). Quantifiers, complex interpolations, unescaped
    identifiers, concatenation and every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _NON_LITERAL_REGEXP_RULE
    ):
        return False
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return False
    metavars = extra.get("metavars")
    if not isinstance(metavars, dict):
        return False
    arg_metavar = metavars.get("$ARG")
    if not isinstance(arg_metavar, dict):
        return False
    tainted_argument = arg_metavar.get("abstract_content")
    if not isinstance(tainted_argument, str) or tainted_argument.strip() == "":
        return False
    source = _matched_source(vulnerability, allow_multiline=True)
    if source is None:
        return False
    template_match = _REGEXP_TEMPLATE_LITERAL_PATTERN.match(source)
    if template_match is None:
        return False
    template = template_match.group(1)
    parsed_template = _split_regexp_template_literal(template)
    if parsed_template is None:
        return False
    static_template, placeholders = parsed_template
    if len(placeholders) == 0:
        return False
    tainted_identifier = tainted_argument.strip()
    for placeholder in placeholders:
        identifier = placeholder.strip()
        if identifier == tainted_identifier:
            return False
        if _ESCAPED_REGEXP_IDENTIFIER_PATTERN.fullmatch(identifier) is None:
            return False
    return _regex_static_template_has_quantifier(static_template) is False


def is_prose_mention_insecure_websocket(vulnerability: dict[str, Any]) -> bool:
    """Suppress a whitespace-bounded `ws://` mention inside documentation prose.

    The upstream regex rule matches every `ws://` token, including a scheme
    mentioned as a word in a natural-language description string. A real
    WebSocket URL always has an authority (or the closing quote of a scheme
    literal) immediately after `://`; only a standalone token bounded by
    whitespace on both sides is prose. Only the detect-insecure-websocket rule
    is suppressed, and real endpoint literals and other rules stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _DETECT_INSECURE_WEBSOCKET_RULE
    ):
        return False
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return False
    lines = extra.get("lines")
    if not isinstance(lines, str):
        return False
    start = vulnerability.get("start")
    end = vulnerability.get("end")
    if not isinstance(start, dict) or not isinstance(end, dict):
        return False
    if _matched_source(vulnerability) != "ws://":
        return False
    start_col = start["col"]
    end_col = end["col"]
    encoded = lines.encode("utf-8")
    before_index = start_col - 2
    after_index = end_col - 1
    if before_index < 0 or after_index >= len(encoded):
        return False
    before = encoded[before_index : before_index + 1]
    after = encoded[after_index : after_index + 1]
    return before in (b" ", b"\t") and after in (b" ", b"\t")


def is_pickle_serialization_avoid_pickle(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress an avoid-pickle finding for a serialization-only pickle call.

    The upstream rule matches any ``pickle.$FUNC(...)`` / ``_pickle.$FUNC(...)``
    call, including serialization through ``dump`` and ``dumps``. The
    code-execution risk the rule describes is in deserializing untrusted data
    (``load``, ``loads``, ``Unpickler``), not in serializing trusted local data.
    Only the ``avoid-pickle`` rule and the ``dump``/``dumps`` functions are
    suppressed; deserialization and every other function stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _PICKLE_SERIALIZATION_RULE
    ):
        return False
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return False
    metavars = extra.get("metavars")
    if not isinstance(metavars, dict):
        return False
    function = metavars.get("$FUNC")
    if not isinstance(function, dict):
        return False
    name = function.get("abstract_content")
    return isinstance(name, str) and name in _PICKLE_SERIALIZATION_FUNCTIONS


def _translation_as_variables(lines: str) -> set[str]:
    variables: set[str] = set()
    for tag in _DJANGO_TAG_PATTERN.finditer(lines):
        body = _DJANGO_QUOTED_STRING_PATTERN.sub(" ", tag.group(1))
        if _DJANGO_TRANSLATION_TAG_PATTERN.search(body) is None:
            continue
        assignment = _DJANGO_AS_VARIABLE_PATTERN.search(body)
        if assignment is not None:
            variables.add(assignment.group(1))
    return variables


def is_non_translation_variable_template_translate_as_no_escape(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a template-translate-as-no-escape finding with a spurious variable.

    The upstream rule targets a translation assigned to a variable with
    ``{% trans ... as $TRANS %}`` or ``{% translate ... as $TRANS %}`` and
    rendered later. Its generic pattern's ellipses can cross tag boundaries, so
    an inline ``{% trans "Targets" %}`` before another tag such as
    ``{% list_separator as sep %}`` binds ``$TRANS`` to ``sep`` from the
    unrelated tag. Django autoescapes the inline translation output, so no
    unescaped translation variable is rendered. Only the
    template-translate-as-no-escape rule, only when the captured ``$TRANS`` is
    not assigned by a ``trans``/``translate ... as`` tag in the matched lines,
    and only when the rule, lines and ``$TRANS`` are present are suppressed;
    genuine translation assignments stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _TEMPLATE_TRANSLATE_AS_NO_ESCAPE_RULE
    ):
        return False
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return False
    lines = extra.get("lines")
    if not isinstance(lines, str):
        return False
    metavars = extra.get("metavars")
    if not isinstance(metavars, dict):
        return False
    trans_metavar = metavars.get("$TRANS")
    if not isinstance(trans_metavar, dict):
        return False
    trans_variable = trans_metavar.get("abstract_content")
    if not isinstance(trans_variable, str) or trans_variable.strip() == "":
        return False
    return trans_variable.strip() not in _translation_as_variables(lines)


def is_sanitized_value_react_dangerously_set_inner_html(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a dangerouslySetInnerHTML finding bound to an already-sanitized name.

    The upstream react-dangerouslysetinnerhtml taint rule treats every function
    parameter as a source and flags any non-literal ``__html`` binding. A prop
    its producer already sanitized (for example the table cells'
    ``sanitizedCellValue`` and ``sanitizedContent``) is still a parameter and
    is reported as raw user input. Only the react-dangerouslysetinnerhtml rule,
    and only when the matched ``__html`` expression is a bare identifier whose
    name explicitly declares it as sanitized (``sanitized`` or ``sanitised``
    followed by an uppercase segment), is suppressed. Raw bindings such as
    ``value`` or ``output``, expressions, property accesses and other rules
    stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _REACT_DANGEROUSLY_SET_INNER_HTML_RULE
    ):
        return False
    source = _matched_source(vulnerability)
    if source is None:
        return False
    return _SANITIZED_HTML_IDENTIFIER_PATTERN.fullmatch(source) is not None


def _link_rel_values(attributes: str) -> list[str]:
    """Extract every rel attribute value from an HTML tag's attribute string."""
    rel_values: list[str] = []
    for attribute in _HTML_ATTRIBUTE_PATTERN.finditer(attributes):
        if attribute.group(1).lower() != "rel":
            continue
        value = attribute.group(2)
        if value is None:
            value = attribute.group(3)
        if value is None:
            value = attribute.group(4)
        rel_values.append(value if value is not None else "")
    return rel_values


def is_canonical_link_missing_integrity(vulnerability: dict[str, Any]) -> bool:
    """Suppress a missing-integrity finding on a canonical metadata link.

    The upstream rule flags every external <link> or <script> without an
    integrity attribute. A ``<link rel="canonical" href="...">`` is a metadata
    hint that never fetches a subresource, so the integrity requirement does not
    apply. Only the missing-integrity rule and only a <link> tag whose single rel
    value is ``canonical`` (case-insensitive) are suppressed; stylesheets,
    scripts, other link relations and other rules stay reportable.
    """
    if str(vulnerability.get("check_id", "")).split(".")[-1] != _MISSING_INTEGRITY_RULE:
        return False
    source = _matched_source(vulnerability, allow_multiline=True)
    if source is None:
        return False
    tag = _LINK_TAG_PATTERN.fullmatch(source)
    if tag is None:
        return False
    rel_values = _link_rel_values(tag.group("attributes"))
    return len(rel_values) == 1 and rel_values[0].strip().lower() == "canonical"


def _pug_attribute_group_end(source: str, open_index: int) -> int | None:
    """Return the index of the parenthesis closing ``source[open_index]``."""
    depth = 0
    quote: str | None = None
    escaped = False
    index = open_index
    while index < len(source):
        char = source[index]
        if quote is not None:
            if escaped is True:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in ("'", '"', "`"):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _skip_pug_attribute_value(source: str, index: int) -> int:
    """Skip a Pug attribute value expression up to a top-level separator."""
    depth = 0
    quote: str | None = None
    escaped = False
    while index < len(source):
        char = source[index]
        if quote is not None:
            if escaped is True:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
        elif char in ("'", '"', "`"):
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and (char.isspace() or char == ","):
            break
        index += 1
    return index


def _is_pug_attribute_unescape(source: str, open_index: int, target_index: int) -> bool:
    """Return whether ``target_index`` is a Pug attribute unescape operator."""
    index = open_index + 1
    while index <= target_index and index < len(source):
        while index < len(source) and source[index] in " \t":
            index += 1
        if index >= len(source) or source[index] == ")":
            return False
        if source[index] == ",":
            index += 1
            continue
        if source[index] in ("'", '"'):
            quote = source[index]
            closing = source.find(quote, index + 1)
            if closing == -1:
                return False
            index = closing + 1
        else:
            key_start = index
            while (
                index < len(source)
                and source[index].isspace() is False
                and source[index] not in "!=,)]}"
            ):
                index += 1
            if index == key_start:
                return False
        while index < len(source) and source[index] in " \t":
            index += 1
        if index == target_index:
            return source.startswith("!=", index)
        if index >= len(source) or source[index] == ")":
            return False
        if source.startswith("!=", index):
            index += 2
        elif source[index] == "=":
            index += 1
        else:
            continue
        while index < len(source) and source[index] in " \t":
            index += 1
        index = _skip_pug_attribute_value(source, index)
    return False


def _is_pug_explicit_unescape_operator_from(
    source: str, start_index: int, target_index: int
) -> bool:
    """Return whether the target is a Pug tag/attribute unescape operator."""
    tag_match = _PUG_TAG_NAME_PATTERN.match(source, start_index)
    if tag_match is None:
        return False
    index = tag_match.end()
    while index <= target_index and index < len(source):
        char = source[index]
        if char in ".#":
            token = _PUG_CLASS_ID_TOKEN_PATTERN.match(source, index + 1)
            if token is None:
                break
            index = token.end()
        elif char == "(":
            group_end = _pug_attribute_group_end(source, index)
            if group_end is None:
                return target_index > index
            if target_index < group_end:
                return _is_pug_attribute_unescape(source, index, target_index)
            index = group_end + 1
        elif source.startswith("&attributes", index):
            index += len("&attributes")
            while index < len(source) and source[index] in " \t":
                index += 1
            if index >= len(source) or source[index] != "(":
                break
            group_end = _pug_attribute_group_end(source, index)
            if group_end is None:
                return target_index > index
            if target_index < group_end:
                return _is_pug_attribute_unescape(source, index, target_index)
            index = group_end + 1
        elif char == ":" and index + 1 < len(source) and source[index + 1] in " \t":
            next_start = index + 1
            while next_start < len(source) and source[next_start] in " \t":
                next_start += 1
            return _is_pug_explicit_unescape_operator_from(
                source, next_start, target_index
            )
        else:
            break
    return index == target_index


def _is_pug_explicit_unescape_operator(source: str, target_index: int) -> bool:
    """Return whether ``target_index`` is Pug's unescaped-output operator."""
    if "#[" in source[:target_index]:
        return True
    return _is_pug_explicit_unescape_operator_from(source, 0, target_index)


def _last_inequality_operator(source: str) -> int | None:
    """Find the last `!=` the rule's greedy regex captures."""
    operator_index = None
    search_from = 0
    while True:
        found = source.find("!=", search_from)
        if found == -1:
            return operator_index
        search_from = found + 2
        if found + 2 >= len(source) or source[found + 2] == "=":
            continue
        operator_index = found


def is_javascript_inequality_template_explicit_unescape(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a Pug finding whose match is a JavaScript `!=` comparison.

    The upstream `template-explicit-unescape` regex matches any `!=` in a
    `.pug` file, including the JavaScript inequality operator inside embedded
    scripts, conditionals or unbuffered code. That is not Pug's unescaped-output
    syntax. Suppress only when the matched token is a JavaScript inequality
    operator, not a Pug tag or attribute unescape; the `!{...}` interpolation
    pattern and every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _TEMPLATE_EXPLICIT_UNESCAPE_RULE
    ):
        return False
    source = _matched_source(vulnerability)
    if source is None or re.match(r"\w", source) is None:
        return False
    operator_index = _last_inequality_operator(source)
    if operator_index is None or source[:operator_index].strip() == "":
        return False
    return _is_pug_explicit_unescape_operator(source, operator_index) is False


def _path_component_kind(expression: ast.expr) -> tuple[str, str] | None:
    """Classify a pathlib path component expression used in a module name."""
    if not isinstance(expression, ast.Attribute):
        return None
    if expression.attr == "stem":
        if isinstance(expression.value, ast.Name):
            return expression.value.id, "stem"
        return None
    if expression.attr != "name":
        return None
    base = expression.value
    parent_count = 0
    while isinstance(base, ast.Attribute) and base.attr == "parent":
        parent_count += 1
        base = base.value
    if parent_count == 0 or not isinstance(base, ast.Name):
        return None
    return base.id, "parent.name"


def _is_local_path_module_fstring(node: ast.expr) -> bool:
    """Return whether an f-string builds a module name from one file path."""
    if not isinstance(node, ast.JoinedStr) or len(node.values) < 3:
        return False
    constants: list[str] = []
    roots: set[str] = set()
    kinds: set[str] = set()
    for value in node.values:
        if isinstance(value, ast.Constant):
            if not isinstance(value.value, str) or value.value == "":
                return False
            constants.append(value.value)
            continue
        if not isinstance(value, ast.FormattedValue):
            return False
        if value.format_spec is not None or value.conversion != -1:
            return False
        component = _path_component_kind(value.value)
        if component is None:
            return False
        root, kind = component
        roots.add(root)
        kinds.add(kind)
    if len(roots) != 1 or kinds != {"parent.name", "stem"}:
        return False
    if len(constants) < 2:
        return False
    if _MODULE_PACKAGE_PREFIX_PATTERN.fullmatch(constants[0]) is None:
        return False
    return all(
        _MODULE_PATH_SEPARATOR_PATTERN.fullmatch(constant) is not None
        for constant in constants[1:]
    )


def is_local_path_module_non_literal_import(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a non-literal-import finding loading a local path-built module.

    The upstream rule flags any ``importlib.import_module($NAME)`` whose module
    name is not a string literal, assuming the name is untrusted input. A local
    step/plugin loader instead derives the module name from a fixed package
    prefix and a scanned repository file's own path, such as
    ``f"steps.{path.parent.name}.{path.stem}"``; those path components are not
    attacker-controlled. Only the non-literal-import rule, and only a
    single-argument ``importlib.import_module()`` call whose f-string argument
    contains dotted package literal segments plus the parent directory name and
    stem of the same path variable, is suppressed. Bare variables, arbitrary
    expressions and every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _NON_LITERAL_IMPORT_RULE
    ):
        return False
    source = _matched_source(vulnerability, allow_multiline=True)
    if source is None:
        return False
    try:
        call = ast.parse(textwrap.dedent(source).strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    if not isinstance(call, ast.Call) or len(call.args) != 1 or call.keywords:
        return False
    function = call.func
    if (
        not isinstance(function, ast.Attribute)
        or not isinstance(function.value, ast.Name)
        or function.value.id != "importlib"
        or function.attr != "import_module"
    ):
        return False
    return _is_local_path_module_fstring(call.args[0])


def _no_csrf_exempt_function_name(
    vulnerability: dict[str, Any], lines: str
) -> str | None:
    """Return the decorated function name of a no-csrf-exempt finding."""
    extra = vulnerability.get("extra")
    metavars = extra.get("metavars") if isinstance(extra, dict) else None
    if isinstance(metavars, dict):
        function_metavar = metavars.get("$R")
        if isinstance(function_metavar, dict):
            abstract_content = function_metavar.get("abstract_content")
            if isinstance(abstract_content, str) and abstract_content.strip() != "":
                return abstract_content.strip()
    match = _SAML_ACS_DEFINITION_PATTERN.search(lines)
    return match.group(1) if match is not None else None


def is_saml_acs_no_csrf_exempt(vulnerability: dict[str, Any]) -> bool:
    """Suppress a no-csrf-exempt finding on a SAML Assertion Consumer Service.

    The upstream rule flags any view decorated with `@csrf_exempt`. A SAML ACS
    endpoint legitimately needs that exemption: the identity provider POSTs a
    signed `SAMLResponse` without a user session or CSRF token, and the view
    processes and validates it through the SAML library. Only the no-csrf-exempt
    rule, only an ACS-named view, and only when its matched body calls
    `process_response` together with SAML response or identity-provider
    validation code are suppressed. Other CSRF-exempt views and every other
    rule stay reportable.
    """
    if str(vulnerability.get("check_id", "")).split(".")[-1] != _NO_CSRF_EXEMPT_RULE:
        return False
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return False
    lines = extra.get("lines")
    if not isinstance(lines, str) or lines.strip() == "":
        return False
    function_name = _no_csrf_exempt_function_name(vulnerability, lines)
    if (
        function_name is None
        or _SAML_ACS_FUNCTION_NAME_PATTERN.search(function_name) is None
    ):
        return False
    if _SAML_RESPONSE_PROCESSING_PATTERN.search(lines) is None:
        return False
    return _SAML_RESPONSE_VALIDATION_PATTERN.search(lines) is not None


def _static_func_expression_class(lines: str) -> ast.ClassDef | None:
    """Parse matched source for a plain class whose sole base is `Func`."""
    try:
        module = ast.parse(textwrap.dedent(lines).strip())
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    if len(module.body) != 1 or not isinstance(module.body[0], ast.ClassDef):
        return None
    class_def = module.body[0]
    if class_def.keywords or class_def.decorator_list:
        return None
    if len(class_def.bases) != 1:
        return None
    base = class_def.bases[0]
    if not (isinstance(base, ast.Name) and base.id == "Func") and not (
        isinstance(base, ast.Attribute) and base.attr == "Func"
    ):
        return None
    return class_def


def is_static_sql_function_extends_custom_expression(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a custom-expression finding for a static `Func` wrapper.

    The upstream `extends-custom-expression` rule matches any class extending a
    Django expression type. A plain subclass that directly extends only `Func`
    (with no other bases, decorators or class keywords) and only sets a literal
    SQL `function` name and `output_field` does not build SQL itself and accepts
    no user-controlled SQL text, so it is not an injection sink. Subclasses that
    define `as_sql`, a custom `template`, another attribute, another base, a
    decorator, class keywords or a dynamic function name remain reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _EXTENDS_CUSTOM_EXPRESSION_RULE
    ):
        return False
    extra = vulnerability.get("extra")
    lines = extra.get("lines") if isinstance(extra, dict) else None
    if not isinstance(lines, str):
        return False
    class_def = _static_func_expression_class(lines)
    if class_def is None:
        return False
    function_name: str | None = None
    has_output_field = False
    for statement in class_def.body:
        if (
            isinstance(statement, ast.Expr)
            and isinstance(statement.value, ast.Constant)
            and isinstance(statement.value.value, str)
        ):
            continue
        if (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
        ):
            target = statement.targets[0].id
            if target == "function":
                if function_name is not None:
                    return False
                if not (
                    isinstance(statement.value, ast.Constant)
                    and isinstance(statement.value.value, str)
                    and _SQL_FUNCTION_NAME_PATTERN.fullmatch(statement.value.value)
                ):
                    return False
                function_name = statement.value.value
                continue
            if target == "output_field":
                if has_output_field is True:
                    return False
                has_output_field = True
                continue
        return False
    return function_name is not None and has_output_field is True


def _is_static_extra_select_value(node: ast.expr) -> bool:
    """Return whether a select mapping value is a literal or named constant."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    return (
        isinstance(node, ast.Name)
        and _NAMED_SQL_CONSTANT_PATTERN.fullmatch(node.id) is not None
    )


def _is_static_extra_order_by(node: ast.expr) -> bool:
    """Return whether an order_by argument is a fixed literal sequence."""
    if not isinstance(node, (ast.List, ast.Tuple)):
        return False
    return all(
        isinstance(element, ast.Constant) and isinstance(element.value, str)
        for element in node.elts
    )


def is_static_select_avoid_query_set_extra(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress an avoid-query-set-extra finding for a static select mapping.

    The upstream rule flags every `.extra()` call except a select mapping with
    literal string values. This filter accepts a select mapping with literal
    string keys and values that are either literal strings or uppercase named
    constants (the Python constant convention), plus an optional order_by list
    of literal strings. Positional arguments, `**kwargs`, dynamic values,
    dynamic ordering and any other `.extra()` keyword (`where`, `params`,
    `tables`, `select_params`) remain reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _AVOID_QUERY_SET_EXTRA_RULE
    ):
        return False
    source = _matched_source(vulnerability, allow_multiline=True)
    if source is None:
        return False
    try:
        expression = ast.parse(textwrap.dedent(source).strip(), mode="eval")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    call = expression.body
    if not isinstance(call, ast.Call) or call.args:
        return False
    function = call.func
    if not isinstance(function, ast.Attribute) or function.attr != "extra":
        return False
    keywords: dict[str, ast.expr] = {}
    for keyword in call.keywords:
        if keyword.arg is None or keyword.arg in keywords:
            return False
        keywords[keyword.arg] = keyword.value
    if not set(keywords).issubset({"select", "order_by"}) or "select" not in keywords:
        return False
    select = keywords["select"]
    if not isinstance(select, ast.Dict) or len(select.keys) == 0:
        return False
    if len(select.keys) != len(select.values):
        return False
    for key, value in zip(select.keys, select.values):
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
            return False
        if _is_static_extra_select_value(value) is False:
            return False
    return "order_by" not in keywords or _is_static_extra_order_by(keywords["order_by"])


def is_build_time_codegen_detect_child_process(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress detect-child-process findings in the build-time API client generator.

    ``packages/grafana-api-clients/src/generator/commands.ts`` is build-time
    tooling: it runs codegen commands from developer-authored ``Variant``
    constants (``variant.generateCommand``) and never handles runtime or user
    input. The upstream detect-child-process rule treats every function
    parameter as attacker-controlled and flags those commands. Only the
    detect-child-process rule inside that generator file is suppressed; runtime
    child_process calls and every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _DETECT_CHILD_PROCESS_RULE
    ):
        return False
    return _GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH_PATTERN.search(path) is not None


def is_non_production_settings_missing_throttle_config(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress a missing-throttle-config finding in non-production settings.

    The upstream Django rule flags any ``REST_FRAMEWORK`` configuration that
    does not define ``DEFAULT_THROTTLE_RATES``. CI, test and development Django
    settings modules (``settings_ci.py``, ``settings_test.py``,
    ``settings_dev.py``, and their prefixed or split-layout equivalents) are
    never served in production, so a missing default throttle there has no
    runtime DoS exposure. Only the missing-throttle-config rule inside such a
    non-production settings module is suppressed; production settings modules
    and every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _MISSING_THROTTLE_CONFIG_RULE
    ):
        return False
    return _NON_PRODUCTION_DJANGO_SETTINGS_PATH_PATTERN.search(path) is not None


def is_non_production_compose_writable_filesystem_service(
    vulnerability: dict[str, Any], path: str
) -> bool:
    """Suppress a writable-filesystem-service finding in a non-production compose fixture.

    The upstream docker-compose rule flags every service that declares an
    ``image`` without ``read_only: true``. Test, development and example
    compose fixtures (for example ``docker-compose.swarm.test.yml``,
    ``docker-compose.swarm.testbed.yml``, ``docker-compose.swarm.dev.yml`` or
    a compose file inside a ``*-example`` directory) are local or CI harnesses,
    not deployed services, so a writable root filesystem there is expected.
    Only the writable-filesystem-service rule in a non-production compose
    file is suppressed; production compose files and every other rule stay
    reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _WRITABLE_FILESYSTEM_SERVICE_RULE
    ):
        return False
    filename = path.rsplit("/", 1)[-1]
    if _COMPOSE_FILE_NAME_PATTERN.match(filename) is None:
        return False
    if _EXAMPLE_COMPOSE_DIRECTORY_PATTERN.search(path) is not None:
        return True
    return _NON_PRODUCTION_COMPOSE_MARKER_PATTERN.search(filename) is not None


def _strip_go_comments_and_literals(source: str) -> str:
    """Blank Go comments and string/rune literals by replacing each with a space."""
    result: list[str] = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        next_char = source[index + 1] if index + 1 < length else ""
        if char == "/" and next_char == "/":
            while index < length and source[index] not in "\r\n":
                index += 1
            result.append(" ")
            continue
        if char == "/" and next_char == "*":
            index += 2
            while index < length:
                if (
                    source[index] == "*"
                    and index + 1 < length
                    and source[index + 1] == "/"
                ):
                    index += 2
                    break
                if source[index] in "\r\n":
                    result.append(source[index])
                index += 1
            result.append(" ")
            continue
        if char in ('"', "'", "`"):
            quote = char
            index += 1
            while index < length:
                if quote != "`" and source[index] == "\\":
                    index += 2
                    continue
                if source[index] == quote:
                    index += 1
                    break
                if source[index] in "\r\n":
                    if quote != "`":
                        break
                    result.append(source[index])
                index += 1
            result.append(" ")
            continue
        result.append(char)
        index += 1
    return "".join(result)


def _go_call_arguments(source: str, open_paren: int) -> list[str] | None:
    """Split the top-level arguments of a Go call whose `(` is at open_paren."""
    arguments: list[str] = []
    depth = 0
    argument_start = open_paren + 1
    index = open_paren + 1
    while index < len(source):
        char = source[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                if char != ")":
                    return None
                argument = source[argument_start:index]
                if argument.strip() != "" or arguments:
                    arguments.append(argument)
                return arguments
            depth -= 1
        elif char == "," and depth == 0:
            arguments.append(source[argument_start:index])
            argument_start = index + 1
        index += 1
    return None


def _go_assignment_targets_variable(source: str, variable: str) -> bool:
    """Return whether a Go assignment statement rebinds variable on its LHS."""
    for match in _GO_ASSIGNMENT_OPERATOR_PATTERN.finditer(source):
        statement_start = (
            max(
                source.rfind("\n", 0, match.start()),
                source.rfind(";", 0, match.start()),
                source.rfind("{", 0, match.start()),
                source.rfind("}", 0, match.start()),
            )
            + 1
        )
        targets_source = source[statement_start : match.start()].strip()
        targets_source = _GO_LEADING_STATEMENT_KEYWORDS_PATTERN.sub("", targets_source)
        targets = [target.strip() for target in targets_source.split(",")]
        if variable in targets:
            return True
    return False


def _go_call_receives_variable(source: str, variable: str) -> bool:
    """Return whether a non-builtin Go call takes variable as an argument."""
    for match in _GO_CALL_START_PATTERN.finditer(source):
        call_name = re.sub(r"\s+", "", match.group(1))
        last_name = call_name.split(".")[-1]
        if (
            call_name in _GO_NON_CALL_KEYWORDS
            or last_name in _GO_NON_CALL_KEYWORDS
            or call_name in _GO_NON_MUTATING_MAP_CALLS
        ):
            continue
        if (
            _GO_DEFERRED_OR_CONCURRENT_CALL_PATTERN.search(source[: match.start()])
            is not None
        ):
            continue
        arguments = _go_call_arguments(source, match.end() - 1)
        if arguments is None:
            continue
        for argument in arguments:
            compact = re.sub(r"\s+", "", argument)
            if compact in (variable, f"&{variable}"):
                return True
    return False


def _go_empty_map_initialization_line(
    source_lines: list[str], variable: str
) -> int | None:
    """Return the line index initializing variable as an empty Go map."""
    pattern = re.compile(
        rf"^\s*(?:var\s+)?{re.escape(variable)}\s*(?::=|=)\s*"
        rf"(?:map\s*\[[^\]\n]+\][^{{}}\n]*\{{\s*\}}"
        rf"|make\s*\(\s*map\s*\[[^\]\n]+\][^,()\n]*\))"
    )
    for index, line in enumerate(source_lines):
        if pattern.match(line) is not None:
            return index
    return None


def _go_map_range_loop_line(source_lines: list[str], variable: str) -> int | None:
    """Return the line index of the Go range loop over variable."""
    pattern = re.compile(rf"^\s*for\b[^\n{{}}]*\brange\s+{re.escape(variable)}\b")
    for index, line in enumerate(source_lines):
        if pattern.match(line) is not None:
            return index
    return None


def is_helper_populated_go_map_iterate_over_empty_map(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress an iterate-over-empty-map finding for a helper-populated map.

    The upstream Trail of Bits Go rule flags a map initialized empty and then
    iterated with `range`, unless it sees direct index writes, increments,
    decrements or Unmarshal into the map. Go maps are reference values, so
    passing the map to a helper function lets the callee populate it and the
    map is no longer statically empty at iteration. Only the
    iterate-over-empty-map rule, only a matching empty map initialization and
    range loop over the captured `$C` variable, and only when that variable is
    passed as an argument to a non-builtin function call before the loop (not
    through `defer` or `go`) are suppressed; other calls, variable reuse and
    every other rule stay reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _ITERATE_OVER_EMPTY_MAP_RULE
    ):
        return False
    extra = vulnerability.get("extra")
    if not isinstance(extra, dict):
        return False
    lines = extra.get("lines")
    if not isinstance(lines, str) or lines.strip() == "":
        return False
    metavars = extra.get("metavars")
    if not isinstance(metavars, dict):
        return False
    map_metavar = metavars.get("$C")
    if not isinstance(map_metavar, dict):
        return False
    variable = map_metavar.get("abstract_content")
    if (
        not isinstance(variable, str)
        or _GO_IDENTIFIER_PATTERN.fullmatch(variable) is None
    ):
        return False
    source_lines = lines.splitlines()
    initialization_line = _go_empty_map_initialization_line(source_lines, variable)
    if initialization_line is None:
        return False
    range_loop_line = _go_map_range_loop_line(source_lines, variable)
    if range_loop_line is None or range_loop_line <= initialization_line:
        return False
    between = _strip_go_comments_and_literals(
        "\n".join(source_lines[initialization_line + 1 : range_loop_line])
    )
    if between.strip() == "":
        return False
    if _go_assignment_targets_variable(between, variable):
        return False
    if re.search(rf"\bclear\s*\(\s*{re.escape(variable)}\s*\)", between) is not None:
        return False
    return _go_call_receives_variable(between, variable)


def _is_http_response_bad_request_call(call: ast.Call) -> bool:
    """Return True when the call constructs a Django HttpResponseBadRequest."""
    if isinstance(call.func, ast.Name):
        return call.func.id == _HTTP_RESPONSE_BAD_REQUEST_NAME
    if isinstance(call.func, ast.Attribute):
        return call.func.attr == _HTTP_RESPONSE_BAD_REQUEST_NAME
    return False


def _is_exception_only_fstring(node: ast.AST) -> bool:
    """Return True for an f-string with literal text and only exception variables."""
    if not isinstance(node, ast.JoinedStr):
        return False
    has_literal_text = False
    has_exception_interpolation = False
    for value in node.values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            if value.value != "":
                has_literal_text = True
            continue
        if not isinstance(value, ast.FormattedValue):
            return False
        if value.conversion != -1 or value.format_spec is not None:
            return False
        if (
            not isinstance(value.value, ast.Name)
            or value.value.id.lower() not in _EXCEPTION_VARIABLE_NAMES
        ):
            return False
        has_exception_interpolation = True
    return has_literal_text and has_exception_interpolation


def is_exception_message_direct_use_httpresponse(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a direct-use-of-httpresponse finding for an exception message.

    The upstream `direct-use-of-httpresponse` rule treats any non-literal
    Django HttpResponse content as attacker-controlled HTML. A 400 Bad Request
    response whose content is an f-string combining a literal error message
    with only a bare exception variable reports a local error condition, not
    attacker-controlled HTML. Only the direct-use-of-httpresponse rule, only
    `HttpResponseBadRequest`, and only such an f-string are suppressed; other
    response classes, user-data interpolations, attribute accesses, format
    conversions, keyword arguments, non-call content and every other rule stay
    reportable.
    """
    if (
        str(vulnerability.get("check_id", "")).split(".")[-1]
        != _DIRECT_USE_OF_HTTPRESPONSE_RULE
    ):
        return False
    source = _matched_source(vulnerability)
    if source is None:
        return False
    try:
        expression = ast.parse(source, mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    if not isinstance(expression, ast.Call):
        return False
    if _is_http_response_bad_request_call(expression) is False:
        return False
    if len(expression.args) != 1 or len(expression.keywords) != 0:
        return False
    return _is_exception_only_fstring(expression.args[0])


def is_len_all_count_performance_lint(vulnerability: dict[str, Any]) -> bool:
    """Suppress a len-all-count finding, which is a query-efficiency lint.

    The upstream SQLAlchemy performance rule flags `len(QUERY.all())` as less
    efficient than `QUERY.count()` because it transfers rows to the client. The
    rule has no attacker-controlled input or security consequence, so it is a
    false positive as a security finding. Only the len-all-count rule is
    suppressed; every other rule stays reportable.
    """
    return str(vulnerability.get("check_id", "")).split(".")[-1] == _LEN_ALL_COUNT_RULE


def _skip_js_string(source: str, index: int) -> int | None:
    """Return the index after the JS quoted string starting at ``index``."""
    quote = source[index]
    index += 1
    while index < len(source):
        char = source[index]
        if char == "\\":
            index += 2
            continue
        if char == quote:
            return index + 1
        if char in "\r\n":
            return None
        index += 1
    return None


def _skip_js_template_literal(source: str, index: int) -> int | None:
    """Return the index after the JS template literal starting at ``index``."""
    index += 1
    while index < len(source):
        char = source[index]
        if char == "\\":
            index += 2
            continue
        if char == "`":
            return index + 1
        if char == "$" and index + 1 < len(source) and source[index + 1] == "{":
            closing = _find_js_matching_delimiter(source, index + 1, "{", "}")
            if closing is None:
                return None
            index = closing + 1
            continue
        index += 1
    return None


def _find_js_matching_delimiter(
    source: str, start: int, opening: str, closing: str
) -> int | None:
    """Return the index of the delimiter matching ``source[start]``."""
    if start >= len(source) or source[start] != opening:
        return None
    depth = 0
    index = start
    while index < len(source):
        char = source[index]
        if char in ('"', "'"):
            next_index = _skip_js_string(source, index)
            if next_index is None:
                return None
            index = next_index
            continue
        if char == "`":
            next_index = _skip_js_template_literal(source, index)
            if next_index is None:
                return None
            index = next_index
            continue
        if char == "/" and index + 1 < len(source):
            if source[index + 1] == "/":
                newline = source.find("\n", index + 2)
                if newline == -1:
                    return None
                index = newline + 1
                continue
            if source[index + 1] == "*":
                comment_end = source.find("*/", index + 2)
                if comment_end == -1:
                    return None
                index = comment_end + 2
                continue
        if char == opening:
            depth += 1
        elif char == closing:
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return None


def _template_literal_interpolations(template: str) -> list[str] | None:
    """Extract the top-level JS template-literal interpolation expressions."""
    if len(template) < 2 or template[0] != "`" or template[-1] != "`":
        return None
    expressions: list[str] = []
    index = 1
    end = len(template) - 1
    while index < end:
        char = template[index]
        if char == "\\":
            decoded = _decode_template_literal_escape(template, index)
            if decoded is None:
                return None
            _, next_index = decoded
            if next_index > end:
                return None
            index = next_index
            continue
        if char == "$" and index + 1 < end and template[index + 1] == "{":
            closing = _find_js_matching_delimiter(template, index + 1, "{", "}")
            if closing is None or closing > end:
                return None
            expressions.append(template[index + 2 : closing])
            index = closing + 1
            continue
        if char == "`":
            return None
        index += 1
    return expressions


def _is_escape_html_call(expression: str) -> bool:
    """Return True when the expression is exactly an ``escapeHtml(...)`` call."""
    stripped = expression.strip()
    function_name = _RAW_HTML_ESCAPE_FUNCTION
    if stripped.startswith(function_name) is False:
        return False
    index = len(function_name)
    if index < len(stripped) and (
        stripped[index].isalnum() or stripped[index] in {"_", "$"}
    ):
        return False
    while index < len(stripped) and stripped[index].isspace():
        index += 1
    if index >= len(stripped) or stripped[index] != "(":
        return False
    closing = _find_js_matching_delimiter(stripped, index, "(", ")")
    return closing == len(stripped) - 1


def _is_js_string_literal(expression: str) -> bool:
    """Return True when the expression is a single JS quoted string literal."""
    if len(expression) < 2 or expression[0] not in ('"', "'"):
        return False
    return _skip_js_string(expression, 0) == len(expression)


def _is_safe_raw_html_property_expression(expression: str) -> bool:
    """Return True for a property chain ending in a numeric ID/counter field."""
    stripped = expression.strip()
    if _JS_PROPERTY_CHAIN_PATTERN.fullmatch(stripped) is None:
        return False
    segments = re.split(r"\s*\.\s*", stripped)
    if any(segment in _RAW_HTML_TAINT_SOURCE_IDENTIFIERS for segment in segments):
        return False
    return segments[-1] in _RAW_HTML_SAFE_NUMERIC_FIELDS


def _is_null_comparison_of_safe_raw_html_property(expression: str) -> bool:
    """Return True for a null/undefined check on a safe numeric property."""
    stripped = expression.strip()
    for pattern in (
        _JS_NULL_COMPARISON_PATTERN,
        _JS_REVERSED_NULL_COMPARISON_PATTERN,
    ):
        match = pattern.fullmatch(stripped)
        if match is not None:
            return _is_safe_raw_html_property_expression(match.group("property"))
    return False


def _split_js_ternary(expression: str) -> tuple[str, str, str] | None:
    """Split a top-level JS conditional into condition, consequent and alternate."""
    question_index: int | None = None
    nested_questions = 0
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    index = 0
    while index < len(expression):
        char = expression[index]
        if char in ('"', "'"):
            next_index = _skip_js_string(expression, index)
            if next_index is None:
                return None
            index = next_index
            continue
        if char == "`":
            next_index = _skip_js_template_literal(expression, index)
            if next_index is None:
                return None
            index = next_index
            continue
        if char == "/" and index + 1 < len(expression):
            if expression[index + 1] == "/":
                newline = expression.find("\n", index + 2)
                if newline == -1:
                    return None
                index = newline + 1
                continue
            if expression[index + 1] == "*":
                comment_end = expression.find("*/", index + 2)
                if comment_end == -1:
                    return None
                index = comment_end + 2
                continue
        if char == "(":
            paren_depth += 1
        elif char == ")":
            if paren_depth == 0:
                return None
            paren_depth -= 1
        elif char == "[":
            bracket_depth += 1
        elif char == "]":
            if bracket_depth == 0:
                return None
            bracket_depth -= 1
        elif char == "{":
            brace_depth += 1
        elif char == "}":
            if brace_depth == 0:
                return None
            brace_depth -= 1
        elif paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            if char == "?":
                next_char = expression[index + 1] if index + 1 < len(expression) else ""
                previous_char = expression[index - 1] if index > 0 else ""
                if next_char not in {"?", "."} and previous_char != "?":
                    if question_index is None:
                        question_index = index
                    else:
                        nested_questions += 1
            elif char == ":" and question_index is not None:
                if nested_questions == 0:
                    return (
                        expression[:question_index].strip(),
                        expression[question_index + 1 : index].strip(),
                        expression[index + 1 :].strip(),
                    )
                nested_questions -= 1
        index += 1
    return None


def _template_interpolations_safe(
    expressions: list[str],
) -> tuple[bool, bool]:
    """Return (all safe, uses escapeHtml) for a list of interpolations."""
    has_escape_html = False
    for expression in expressions:
        is_safe, uses_escape_html = _raw_html_safe_interpolation(expression)
        if is_safe is False:
            return False, False
        has_escape_html = has_escape_html or uses_escape_html
    return True, has_escape_html


def _raw_html_safe_interpolation(expression: str) -> tuple[bool, bool]:
    """Return (is safe, uses escapeHtml) for one interpolation expression."""
    stripped = expression.strip()
    if stripped == "":
        return False, False
    if _is_escape_html_call(stripped):
        return True, True
    if _JS_NUMBER_LITERAL_PATTERN.fullmatch(stripped) is not None:
        return True, False
    if _is_safe_raw_html_property_expression(stripped):
        return True, False
    if _is_js_string_literal(stripped):
        return True, False
    if stripped[0] == "(" and stripped[-1] == ")":
        closing = _find_js_matching_delimiter(stripped, 0, "(", ")")
        if closing == len(stripped) - 1:
            return _raw_html_safe_interpolation(stripped[1:-1])
    if stripped[0] == "`":
        inner_expressions = _template_literal_interpolations(stripped)
        if inner_expressions is not None:
            return _template_interpolations_safe(inner_expressions)
    ternary_parts = _split_js_ternary(stripped)
    if ternary_parts is not None:
        condition, consequent, alternate = ternary_parts
        if _is_null_comparison_of_safe_raw_html_property(condition) is False:
            return False, False
        consequent_safe, consequent_escape_html = _raw_html_safe_interpolation(
            consequent
        )
        alternate_safe, alternate_escape_html = _raw_html_safe_interpolation(alternate)
        return (
            consequent_safe and alternate_safe,
            consequent_escape_html or alternate_escape_html,
        )
    return False, False


def is_escaped_template_literal_raw_html_format(
    vulnerability: dict[str, Any],
) -> bool:
    """Suppress a raw-html-format finding for an escaped template literal.

    The upstream express raw-html-format taint rule recognizes sanitizer calls
    only when the function name matches ``valid|sanitiz``, so common HTML
    escapers such as ``escapeHtml`` are treated as unsanitized. Suppress only a
    raw-html-format template-literal sink whose interpolations are all either
    ``escapeHtml(...)`` calls or plain numeric ID/counter fields and
    null-checked conditionals, with at least one ``escapeHtml(...)`` call. Raw
    user-data interpolations, concatenation, util.format() and every other rule
    stay reportable.
    """
    if str(vulnerability.get("check_id", "")).split(".")[-1] != _RAW_HTML_FORMAT_RULE:
        return False
    source = _matched_source(vulnerability, allow_multiline=True)
    if source is None:
        return False
    expressions = _template_literal_interpolations(source)
    if expressions is None or len(expressions) == 0:
        return False
    is_safe, has_escape_html = _template_interpolations_safe(expressions)
    return is_safe and has_escape_html


_RULE_RECOMMENDATIONS_PATH = pathlib.Path(__file__).parent / "rule_recommendations.json"


@functools.cache
def load_rule_recommendations() -> dict[str, str]:
    """Load the table of remediation advice, keyed by the full rule check id."""
    with _RULE_RECOMMENDATIONS_PATH.open(encoding="utf-8") as table_file:
        table: dict[str, str] = json.load(table_file)
    return table


def get_recommendation(check_id: str | None, fix: str | None) -> str:
    """Pick the remediation advice for a finding.

    Most rules ship no autofix, which used to leave the recommendation empty. The
    autofix is kept when the rule has one, otherwise the advice written for the rule
    is used. Rules missing from the table keep an empty recommendation.

    Args:
        check_id: Full check id of the rule that raised the finding.
        fix: Autofix suggested by the rule, empty or None when the rule has none.

    Returns:
        The recommendation, or an empty string when none is available.
    """
    if fix is not None and len(fix.strip()) > 0:
        return fix
    if check_id is None:
        return ""
    return load_rule_recommendations().get(check_id, "")


def parse_results(
    json_output: dict[str, Any],
    package_name: str | None = None,
    bundle_id: str | None = None,
    harmony_bundle_name: str | None = None,
    repository_url: str | None = None,
    commit_hash: str | None = None,
    provider: str | None = None,
    archive_content_url: str | None = None,
) -> Iterator[Vulnerability]:
    """Parses JSON generated Semgrep results and yield vulnerability entries.

    Args:
        json_output: Semgrep json output.
        package_name: optional application package name to augment the vulnerability location.
        bundle_id: optional bundle identifier to augment the vulnerability location.
        harmony_bundle_name: optional HarmonyOS bundle name to augment vulnerability location.
        repository_url: optional repository URL to augment the vulnerability location.
        commit_hash: optional commit hash of the scanned repository.
        provider: optional provider of the scanned repository.
        archive_content_url: optional content URL of the scanned repository archive.

    Yields:
        Vulnerability entry.
    """

    vulnerabilities = json_output.get("results", [])
    path = json_output.get("path", "")

    is_mobile_asset = any(
        identifier not in (None, "")
        for identifier in (package_name, bundle_id, harmony_bundle_name)
    )

    for vulnerability in vulnerabilities:
        vulnerability_path = path or vulnerability.get("path")
        if is_nashorn_engine_resource_eval_detected(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_ci_i18n_check_script_path_join_traversal(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_google_play_services_object_deserialization(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_unit_test_file_unknown_value_with_script_tag(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_example_or_test_script_unverified_ssl_context(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_example_directory_detected_private_key(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_example_directory_no_new_privileges(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_build_time_codegen_detect_child_process(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_non_production_compose_writable_filesystem_service(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_firebase_iid_weak_rsa(vulnerability, vulnerability_path or ""):
            continue
        if is_standard_executable_permissions_insecure_file_permissions(vulnerability):
            continue
        if is_percent_formatting_incomplete_sanitization(vulnerability):
            continue
        if is_prose_mention_insecure_websocket(vulnerability):
            continue
        if is_escaped_template_literal_detect_non_literal_regexp(vulnerability):
            continue
        if is_escaped_template_literal_raw_html_format(vulnerability):
            continue
        if is_pickle_serialization_avoid_pickle(vulnerability):
            continue
        if is_non_translation_variable_template_translate_as_no_escape(vulnerability):
            continue
        if is_sanitized_value_react_dangerously_set_inner_html(vulnerability):
            continue
        if is_canonical_link_missing_integrity(vulnerability):
            continue
        if is_javascript_inequality_template_explicit_unescape(vulnerability):
            continue
        if is_local_path_module_non_literal_import(vulnerability):
            continue
        if is_saml_acs_no_csrf_exempt(vulnerability):
            continue
        if is_static_sql_function_extends_custom_expression(vulnerability):
            continue
        if is_len_all_count_performance_lint(vulnerability):
            continue
        if is_exception_message_direct_use_httpresponse(vulnerability):
            continue
        if is_helper_populated_go_map_iterate_over_empty_map(vulnerability):
            continue
        if is_non_production_settings_missing_throttle_config(
            vulnerability, vulnerability_path or ""
        ):
            continue
        if is_static_select_avoid_query_set_extra(vulnerability):
            continue
        if is_ci_workflow_path_finding(vulnerability):
            continue
        if is_maintainer_controlled_context_run_shell_injection(vulnerability):
            continue
        if is_scoped_message_handler_insufficient_postmessage_origin_validation(
            vulnerability
        ):
            continue
        if is_telemetry_listener_insufficient_postmessage_origin_validation(
            vulnerability
        ):
            continue
        if is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        ):
            continue
        if is_constant_payload_wildcard_postmessage(vulnerability):
            continue
        if is_embedded_keyword_logger_credential_disclosure(vulnerability):
            continue
        if is_non_secret_logger_credential_disclosure(vulnerability):
            continue
        if is_mobile_asset is True and is_browser_console_log_unsafe_format_string(
            vulnerability
        ):
            continue
        extra = vulnerability.get("extra", {})
        description = filter_description(extra.get("message", ""))
        title = construct_vulnerability_title(vulnerability.get("check_id"))
        metadata = extra.get("metadata", {})
        impact = metadata.get("impact", "UNKNOWN")
        recommendation = get_recommendation(
            vulnerability.get("check_id"), extra.get("fix", "")
        )
        references = {
            parse.urlparse(value).netloc or value: value
            for value in metadata.get("references", [])
        }

        technical_detail = construct_technical_detail(vulnerability, path)
        vulnerability_location = None
        if vulnerability_path is not None:
            vulnerability_location = _prepare_vulnerability_location(
                file_path=vulnerability_path,
                code_location=_get_code_location(vulnerability),
                package_name=package_name,
                bundle_id=bundle_id,
                harmony_bundle_name=harmony_bundle_name,
                repository_url=repository_url,
                commit_hash=commit_hash,
                provider=provider,
                archive_content_url=archive_content_url,
            )
        lines = vulnerability["extra"].get("lines", "").strip()[:LINE_SIZE_MAX]

        yield Vulnerability(
            entry=kb.Entry(
                title=title,
                risk_rating=impact,
                short_description=description,
                description=description,
                references=references,
                recommendation=recommendation,
                security_issue=True,
                privacy_issue=False,
                has_public_exploit=False,
                targeted_by_malware=False,
                targeted_by_ransomware=False,
                targeted_by_nation_state=False,
            ),
            technical_detail=technical_detail,
            risk_rating=RISK_RATING_MAPPING[impact],
            vulnerability_location=vulnerability_location,
            vuln_dna=_compute_vulnerability_dna(title, lines, vulnerability_location),
        )


def get_file_type(content: bytes, path: str | None) -> str:
    mime = magic.from_buffer(content, mime=True)
    if mime in [
        "application/gzip",
        "application/zip",
        "application/x-bzip2",
        "application/x-xz",
        "application/x-tar",
    ]:
        return str(mimetypes.guess_extension(mime) or ".bin")

    if path is None:
        file_type = mimetypes.guess_extension(mime)
        return str(file_type)
    else:
        file_split = os.path.splitext(path)[1]
        if len(file_split) < 2:
            return get_file_type(content, None)
        return file_split


@tenacity.retry(
    stop=tenacity.stop_after_attempt(NUMBER_RETRIES),
    retry=tenacity.retry_if_exception_type(requests.exceptions.RequestException),
    retry_error_callback=lambda retry_state: (
        retry_state.outcome.result() if retry_state.outcome is not None else None
    ),
)
def _download_file(file_url: str) -> bytes | None:
    """Download a file.

    Args:
        file_url : The URL of the file to download.

    Returns:
        bytes: The content of the file.
    """
    response = requests.get(file_url, timeout=DOWNLOAD_REQUEST_TIMEOUT)
    if response.status_code == 200 and isinstance(response.content, bytes) is True:
        return response.content

    return None


def get_file_content(message: m.Message) -> bytes | None:
    """Get the file content from a message.

    Args:
        message : The message containing the file data.

    Returns:
        bytes: The content of the file.
    """
    content = message.data.get("content")
    if isinstance(content, bytes) is True:
        return content
    content_url: str | None = message.data.get("content_url")
    if content_url is not None:
        try:
            content = _download_file(content_url)
        except requests.exceptions.RequestException as e:
            logger.error("Could not download file %s. Error: %s.", content_url, e)
        return content

    return None
