"""Unittests for Semgrep Agent Utilities"""

import ast
from typing import Any

import pytest
import requests
import requests_mock as reqs_mock
from ostorlab.agent.message import message as m
from ostorlab.agent.mixins import (
    agent_report_vulnerability_mixin as vulnerability_mixin,
)

from agent import utils


def testConstructTechnicalDetail_allDetailsProvided_returnsTechnicalDetail(
    vulnerabilities: list[dict[str, Any]],
) -> None:
    """Unittest for the technical detail generation:
    case when all details are provided
    """
    vulnerability_json = vulnerabilities[0]
    technical_detail = utils.construct_technical_detail(
        vulnerability_json, "tests/files/vulnerable.java"
    )

    assert (
        technical_detail
        == "Cbc Padding Oracle: Using CBC with PKCS5Padding is susceptible to padding "
        "oracle attacks. A malicious actor could discern the difference between "
        "plaintext with valid or invalid padding. Further, CBC mode does not include "
        "any integrity checks. Use 'AES/GCM/NoPadding' instead.\n"
        "    \n"
        "The issue was detected in `tests/files/vulnerable.java`, line `28`, column "
        "`44`, below is a code snippet from the vulnerable code\n"
        "```java\n"
        "Cipher cipher = Cipher.getInstance('AES/CBC/PKCS5Padding');\n"
        "```"
    )


def testParseResults_whenVulnerabilitiesAreFound_returnsVulnerability(
    semgrep_json_output: dict[str, Any],
    vulnerabilities: list[dict[str, Any]],
) -> None:
    """Unittest for the results parser:
    case when vulnerabilities are found
    """
    for idx, vulnerability in enumerate(utils.parse_results(semgrep_json_output)):
        vuln = vulnerability.entry
        assert vuln.title == "Cbc Padding Oracle"
        assert vuln.risk_rating == "MEDIUM"
        assert vuln.recommendation == "AES/GCM/NoPadding"
        assert (
            vuln.description
            == "Using CBC with PKCS5Padding is susceptible to padding oracle attacks. "
            "A malicious actor could discern the difference between plaintext with "
            "valid or invalid padding. Further, CBC mode does not include any "
            "integrity checks. Use 'AES/GCM/NoPadding' instead."
        )

        assert (
            list(vuln.references.values())
            == vulnerabilities[idx]["extra"]["metadata"]["references"]
        )
        assert not any(
            [
                vuln.has_public_exploit,
                vuln.privacy_issue,
                vuln.targeted_by_malware,
                vuln.targeted_by_nation_state,
                vuln.targeted_by_ransomware,
            ]
        )
        assert vuln.security_issue is True


def testParseResults_whenNoVulnerabilitiesAreFound_returnsVulnerability(
    semgrep_json_output: dict[str, Any],
) -> None:
    """Unittest for the results parser:
    case when no vulnerabilities are found
    """
    semgrep_json_output["results"] = []

    assert next(utils.parse_results(semgrep_json_output), None) is None


def testGetFileType_withPathProvided_returnsFileType(
    scan_message_file: m.Message,
) -> None:
    """Unittest for the file type extraction:
    case when the path is provided
    """
    content = scan_message_file.data["content"]
    path = scan_message_file.data["path"]
    file_type = utils.get_file_type(content, path)

    assert file_type == ".java"


def testGetFileType_withoutPathProvided_returnsFileType(
    scan_message_file: m.Message,
) -> None:
    """Unittest for the file type extraction:
    case when the path is not provided
    """
    content = scan_message_file.data["content"]
    file_type = utils.get_file_type(content, None)

    assert file_type == ".java"


def testConstructVulnerabilityTitle_whenCheckIdIsAvailable_returnsTitle() -> None:
    """Unittest for the title construction:
    case when check id is available
    """
    check_id = "java.lang.security.audit.cbc-padding-oracle.cbc-padding-oracle"

    title = utils.construct_vulnerability_title(check_id)

    assert title == "Cbc Padding Oracle"


def testConstructVulnerabilityTitle_whenCheckIdIsNotAvailable_raisesException() -> None:
    """Unittest for the title construction:
    case when check id is missing
    """
    with pytest.raises(ValueError) as exception:
        utils.construct_vulnerability_title(None)

    assert exception.typename == "ValueError"
    assert exception.value.args[0] == "Check ID is not defined"


def testFilterDescription_caseRegexRedos_returnFilteredDescription() -> None:
    """Unit test for filter description:
    case when regex ReDos description
    """
    description = (
        "RegExp() called with a token function argument, this might allow an attacker to cause "
        "a Regular Expression Denial-of-Service (ReDoS) within your application as RegExP blocks "
        "the main thread. For this reason, it is recommended to use hardcoded regexes instead. If "
        "your regex is run on user-controlled input, consider performing input validation or use a "
        "regex checking/sanitization library such as https://www.npmjs.com/package/recheck to verify "
        "that the regex does not appear vulnerable to ReDoS."
    )

    filtered_description = utils.filter_description(description)

    assert (
        filtered_description
        == "RegExp() called with a function argument, this might allow an attacker to cause a Regular "
        "Expression Denial-of-Service (ReDoS) within your application as RegExP blocks the main thread. "
        "For this reason, it is recommended to use hardcoded regexes instead. If your regex is run on "
        "user-controlled input, consider performing input validation or use a regex checking/sanitization "
        "library such as https://www.npmjs.com/package/recheck to verify that the regex does not appear "
        "vulnerable to ReDoS."
    )


def testGetFileContent_whenContentIsNotNone_returnTheContent() -> None:
    """Test that the content is returned when it is not empty."""
    message = m.Message.from_data(
        selector="v3.asset.file.android.apk", data={"content": b"content"}
    )

    content = utils.get_file_content(message)

    assert content == b"content"


def testGetFileContent_whenContentIsEmpty_shouldTryToDownloadTheFile(
    requests_mock: reqs_mock.mocker.Mocker,
) -> None:
    """Test that the file is downloaded when the content is empty."""
    message = m.Message.from_data(
        selector="v3.asset.file.android.apk",
        data={"content_url": "https://example.com/legendary.apk"},
    )
    requests_mock.get(
        "https://example.com/legendary.apk", content=b"downloaded_content"
    )

    content = utils.get_file_content(message)

    assert content == b"downloaded_content"


def testGetFileContent_whenContentUrlIsUnreacheable_shouldRetryThreeTimes(
    requests_mock: reqs_mock.mocker.Mocker,
) -> None:
    """Test that the file download is retried three times."""
    message = m.Message.from_data(
        selector="v3.asset.file.android.apk",
        data={"content_url": "https://example.com/legendary.apk"},
    )
    download_file_mock = requests_mock.get(
        "https://example.com/legendary.apk", exc=requests.exceptions.ConnectionError
    )

    content = utils.get_file_content(message)

    assert content is None
    assert download_file_mock.call_count == 3


def testGetFileContent_whenNoContentIsAvailable_shouldReturnNone() -> None:
    """Test that None is returned when no content is available."""
    message = m.Message.from_data(selector="v3.asset.file.android.apk", data={})

    content = utils.get_file_content(message)

    assert content is None


@pytest.mark.parametrize(
    ("repository_url", "expected_repository_name"),
    [
        (
            "https://github.com/org/repo.git",
            "repo",
        ),
        (
            "https://github.com/org/repo/",
            "repo",
        ),
    ],
)
def testConstructRepositoryAssetDirectoryName_whenRepositoryUrlHasSuffixes_returnsAssetDirectory(
    repository_url: str,
    expected_repository_name: str,
    repository_commit_hash: str,
) -> None:
    """Repository URLs with .git or trailing slash use the bare repo name."""
    asset_directory = utils.construct_repository_asset_directory_name(
        repository_url, repository_commit_hash
    )

    assert asset_directory == f"{expected_repository_name}_{repository_commit_hash}"


def testConstructRepositoryAssetDirectoryName_whenRepositoryUrlHasNoSuffix_returnsAssetDirectory(
    repository_commit_hash: str,
) -> None:
    """Repository URLs without .git or trailing slash still derive the repo name."""
    repository_url = "https://github.com/org/repo"

    asset_directory = utils.construct_repository_asset_directory_name(
        repository_url, repository_commit_hash
    )

    assert asset_directory == f"repo_{repository_commit_hash}"


def testConstructRepositoryArchiveAssetDirectoryName_whenContentUrlHasQueryString_returnsAssetDirectory() -> (
    None
):
    """Archive content URL query strings are ignored when deriving the directory."""
    content_url = "https://example.com/uploads/cc3714?X-Goog-Algorithm=GOO"

    asset_directory = utils.construct_repository_archive_asset_directory_name(
        content_url
    )

    assert asset_directory == "cc3714"


def testConstructRepositoryArchiveAssetDirectoryName_whenUploadUrlHasPathAfterId_returnsUploadId() -> (
    None
):
    """Archive content URLs with extra path segments use the upload id."""
    content_url = "https://example.com/uploads/cc3714/archive/main.zip"

    asset_directory = utils.construct_repository_archive_asset_directory_name(
        content_url
    )

    assert asset_directory == "cc3714"


def testConstructRepositoryArchiveAssetDirectoryName_whenContentUrlHasNoUploadsSegment_raisesValueError() -> (
    None
):
    """Archive content URLs without an `uploads` segment are rejected, not silently accepted."""
    content_url = "https://github.com/org/repo/archive/main.zip"

    with pytest.raises(ValueError):
        utils.construct_repository_archive_asset_directory_name(content_url)


def testConstructRepositoryArchiveAssetDirectoryName_whenUploadsHasNoIdAfter_raisesValueError() -> (
    None
):
    """Archive content URLs ending at `uploads` with no following id are rejected."""
    content_url = "https://example.com/uploads"

    with pytest.raises(ValueError):
        utils.construct_repository_archive_asset_directory_name(content_url)


def testShouldExcludePath_whenPathMatchesWorkspacePattern_shouldReturnTrue() -> None:
    result = utils.should_exclude_path("/workspace/src/main.py", [r"^/workspace(/|$)"])

    assert result is True


def testShouldExcludePath_whenPathDoesNotMatch_shouldReturnFalse() -> None:
    result = utils.should_exclude_path("/tmp/main.py", [r"^/workspace(/|$)"])

    assert result is False


def testShouldExcludePath_whenSimilarPrefixNotUnderWorkspace_shouldReturnFalse() -> (
    None
):
    result = utils.should_exclude_path("/workspace_backup/a.py", [r"^/workspace(/|$)"])

    assert result is False


def testShouldExcludePath_whenPathIsNone_shouldReturnFalse() -> None:
    result = utils.should_exclude_path(None, [r"^/workspace(/|$)"])

    assert result is False


def testShouldExcludePath_whenExcludePathsIsEmpty_shouldReturnFalse() -> None:
    result = utils.should_exclude_path("/workspace/a.py", [])

    assert result is False


def testShouldExcludePath_whenExcludePathsIsNone_shouldReturnFalse() -> None:
    result = utils.should_exclude_path("/workspace/a.py", None)

    assert result is False


def testShouldExcludePath_whenRegexIsInvalid_shouldSkipPatternAndReturnFalse() -> None:
    result = utils.should_exclude_path("/workspace/a.py", ["[invalid("])

    assert result is False


def _logger_credential_disclosure_vulnerability(
    lines: str,
    *,
    format_string: str | None = None,
    check_id: str = (
        "python.lang.security.audit.logging.python-logger-credential-disclosure"
    ),
) -> dict[str, Any]:
    """Build a python-logger-credential-disclosure finding mirroring the registry
    check id and the `$FORMAT_STRING` metavariable the rule captures."""
    metavars = {
        "$LOGGER_OBJ": {"abstract_content": "logger"},
        "$LOGGER_CALL": {"abstract_content": "warning"},
    }
    if format_string is not None:
        metavars["$FORMAT_STRING"] = {"abstract_content": format_string}
    return {
        "check_id": check_id,
        "path": "logger.py",
        "start": {"line": 1, "col": 1},
        "end": {"line": 5, "col": 1},
        "extra": {
            "lines": lines,
            "message": "Detected a python logger call with a potential hardcoded "
            "secret being logged.",
            "metavars": metavars,
            "metadata": {"technology": ["python"], "impact": "MEDIUM"},
            "severity": "WARNING",
        },
    }


LOGGER_CREDENTIAL_FP_LINES = (
    "logger.warning(\n"
    '    "oauth_refresh.token_url_missing connector_id=%s tenant=%s '
    'connector_type=%s",\n'
    "    connector.id,\n"
    "    tenant_id,\n"
    "    connector_type,\n"
    ")"
)
LOGGER_CREDENTIAL_FP_FORMAT_STRING = (
    '"oauth_refresh.token_url_missing connector_id=%s tenant=%s connector_type=%s"'
)


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenKeywordEmbedded_returnsTrue() -> (
    None
):
    """The credential keyword only appears inside the event identifier
    token_url_missing, so the finding is a false positive."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        LOGGER_CREDENTIAL_FP_LINES,
        format_string=LOGGER_CREDENTIAL_FP_FORMAT_STRING,
    )

    assert utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is True


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenMetavarMissing_returnsTrue() -> (
    None
):
    """Without the $FORMAT_STRING metavar the format string is recovered from the
    matched lines, so the embedded-keyword finding is still suppressed."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        LOGGER_CREDENTIAL_FP_LINES
    )

    assert utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is True


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenStandaloneToken_returnsFalse() -> (
    None
):
    """A format string naming the credential as a standalone word is a genuine
    disclosure and must stay reported."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        'logger.info("token: %s", token)',
        format_string='"token: %s"',
    )

    assert (
        utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is False
    )


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenStandaloneApiKey_returnsFalse() -> (
    None
):
    """The upstream rule's own `api key %s` test case is not suppressed."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        'logger.error("api call using api key %s failed", api_key)',
        format_string='"api call using api key %s failed"',
    )

    assert (
        utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is False
    )


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenStandaloneSecret_returnsFalse() -> (
    None
):
    """The upstream rule's own `my secret value: %s` test case is not suppressed."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        'logger.info("here is my secret value: %s", secret)',
        format_string='"here is my secret value: %s"',
    )

    assert (
        utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is False
    )


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenStandalonePassword_returnsFalse() -> (
    None
):
    """A format string logging a password with a standalone keyword is not suppressed."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        'logger.debug("password: %s", password)',
        format_string='"password: %s"',
    )

    assert (
        utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is False
    )


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenSingleQuotedFormatString_returnsTrue() -> (
    None
):
    """Single-quoted format strings are handled the same way."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        "logger.warning('oauth_refresh.token_url_missing connector_id=%s', cid)",
        format_string="'oauth_refresh.token_url_missing connector_id=%s'",
    )

    assert utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is True


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenOtherRule_returnsFalse() -> (
    None
):
    """The suppression is scoped to the python-logger-credential-disclosure rule."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        LOGGER_CREDENTIAL_FP_LINES,
        format_string=LOGGER_CREDENTIAL_FP_FORMAT_STRING,
        check_id="python.lang.security.audit.some-other-rule",
    )

    assert (
        utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is False
    )


def testIsEmbeddedKeywordLoggerCredentialDisclosure_whenNoExtra_returnsFalse() -> None:
    """A finding with no extractable format string is never suppressed."""
    vulnerability = {
        "check_id": "python.lang.security.audit.logging.python-logger-credential-disclosure"
    }

    assert (
        utils.is_embedded_keyword_logger_credential_disclosure(vulnerability) is False
    )


def testParseResults_whenLoggerCredentialKeywordEmbedded_suppressesFinding() -> None:
    """The exact false positive observed on AiSOC-main is not reported."""
    json_output = {
        "results": [
            _logger_credential_disclosure_vulnerability(
                LOGGER_CREDENTIAL_FP_LINES,
                format_string=LOGGER_CREDENTIAL_FP_FORMAT_STRING,
            )
        ],
        "path": "logger.py",
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenLoggerCredentialKeywordEmbeddedWithoutMetavar_suppressesFinding() -> (
    None
):
    """The same false positive is suppressed through the lines fallback."""
    json_output = {
        "results": [
            _logger_credential_disclosure_vulnerability(LOGGER_CREDENTIAL_FP_LINES)
        ],
        "path": "logger.py",
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenLoggerLogsStandaloneToken_keepsFinding() -> None:
    """A genuine token disclosure still yields the vulnerability."""
    json_output = {
        "results": [
            _logger_credential_disclosure_vulnerability(
                'logger.info("token: %s", token)',
                format_string='"token: %s"',
            )
        ],
        "path": "logger.py",
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Python Logger Credential Disclosure"


def testParseResults_whenLoggerCredentialKeywordEmbeddedOtherRule_keepsFinding() -> (
    None
):
    """Findings from other rules with the same lines are still reported."""
    json_output = {
        "results": [
            _logger_credential_disclosure_vulnerability(
                LOGGER_CREDENTIAL_FP_LINES,
                format_string=LOGGER_CREDENTIAL_FP_FORMAT_STRING,
                check_id="python.lang.security.audit.some-other-rule",
            )
        ],
        "path": "logger.py",
    }

    assert len(list(utils.parse_results(json_output))) == 1


@pytest.mark.parametrize(
    "label",
    [
        "credentials",
        "tokens",
        "secrets",
        "passwords",
        "api keys",
        "access_token",
        "refresh_token",
        "client_secret",
        "user_password",
        "auth_token",
        "bearer_token",
        "mytoken",
        "token_url_missing token",
        "token_url_missing access_token",
        "token_url_missing credentials",
    ],
)
def testParseResults_whenCredentialNameIsPluralOrCompound_keepsFinding(
    label: str,
) -> None:
    format_string = f"{label}: %s"
    finding = _logger_credential_disclosure_vulnerability(
        f'logger.info("{format_string}", value)', format_string=format_string
    )

    assert (
        len(list(utils.parse_results({"results": [finding], "path": "logger.py"}))) == 1
    )


DELETE_CREDENTIAL_ID_FP_LINES = (
    "logger.exception(\n"
    '            "delete_test_credential failed for test_credential_id=%s",\n'
    "            test_credential_id,\n"
    "        )"
)
DELETE_CREDENTIAL_ID_FP_FORMAT_STRING = (
    '"delete_test_credential failed for test_credential_id=%s"'
)
DELETED_CREDENTIAL_ID_FP_LINES = (
    "logger.info(\n"
    "            \"Deleted test credential with ID '%s' for organisation %s\",\n"
    "            credential.id,\n"
    "            organisation.id,\n"
    "        )"
)
DELETED_CREDENTIAL_ID_FP_FORMAT_STRING = (
    "\"Deleted test credential with ID '%s' for organisation %s\""
)
ACCESS_TOKEN_REFUSED_FP_LINES = 'logger.warning("Access token refused: %s", e)'
ACCESS_TOKEN_REFUSED_FP_FORMAT_STRING = '"Access token refused: %s"'


@pytest.mark.parametrize(
    ("lines", "format_string"),
    [
        (DELETE_CREDENTIAL_ID_FP_LINES, DELETE_CREDENTIAL_ID_FP_FORMAT_STRING),
        (DELETED_CREDENTIAL_ID_FP_LINES, DELETED_CREDENTIAL_ID_FP_FORMAT_STRING),
        (ACCESS_TOKEN_REFUSED_FP_LINES, ACCESS_TOKEN_REFUSED_FP_FORMAT_STRING),
        (
            'logger.warning("Access token refused: %s", Exc)',
            '"Access token refused: %s"',
        ),
        (
            (
                'logger.exception("delete_test_credential failed for test_credential_id=%s", '
                "credential.test_credential_id)"
            ),
            '"delete_test_credential failed for test_credential_id=%s"',
        ),
        (
            'logger.info("Deleted test credential with ID %s", credential.account_id)',
            '"Deleted test credential with ID %s"',
        ),
        (
            'logger.info("Deleted test credential with ID %s", id)',
            '"Deleted test credential with ID %s"',
        ),
        (
            'logger.info("Deleted test credential with ID %s", pk)',
            '"Deleted test credential with ID %s"',
        ),
        (
            'logger.info("Deleted test credential with ID %s", credential.ids)',
            '"Deleted test credential with ID %s"',
        ),
    ],
)
def testIsNonSecretLoggerCredentialDisclosure_whenLoggedValuesAreNotSecrets_returnsTrue(
    lines: str,
    format_string: str,
) -> None:
    vulnerability = _logger_credential_disclosure_vulnerability(
        lines, format_string=format_string
    )

    assert utils.is_non_secret_logger_credential_disclosure(vulnerability) is True


@pytest.mark.parametrize(
    "lines",
    [
        'logger.info("id=%s", test_credential_id, extra=token)',
        'logger.info("id=%s", *values)',
        'logger.info("id=%s")',
    ],
)
def testIsNonSecretLoggerCredentialDisclosure_whenCallHasUnsupportedArguments_returnsFalse(
    lines: str,
) -> None:
    """Keyword, starred and missing arguments stay conservative and reportable."""
    vulnerability = _logger_credential_disclosure_vulnerability(
        lines, format_string='"id=%s"'
    )

    assert utils.is_non_secret_logger_credential_disclosure(vulnerability) is False


def testIsNonSecretLoggerCredentialDisclosure_whenIdentifierLinesLackMetavar_returnsTrue() -> (
    None
):
    vulnerability = _logger_credential_disclosure_vulnerability(
        DELETE_CREDENTIAL_ID_FP_LINES
    )

    assert utils.is_non_secret_logger_credential_disclosure(vulnerability) is True


@pytest.mark.parametrize(
    ("lines", "format_string"),
    [
        (
            'logger.info("token: %s", token)',
            '"token: %s"',
        ),
        (
            "logger.info(\"Deleted test credential with ID '%s'\", credential)",
            "\"Deleted test credential with ID '%s'\"",
        ),
        (
            'logger.info("test_credential_id=%s", credential)',
            '"test_credential_id=%s"',
        ),
        (
            "logger.info(\"Deleted test credential with ID '%s' for %s\", credential.id, token)",
            "\"Deleted test credential with ID '%s' for %s\"",
        ),
        (
            'logger.warning("Access token refused: %s", token)',
            '"Access token refused: %s"',
        ),
        (
            'logger.warning("Access token refused: %s", value)',
            '"Access token refused: %s"',
        ),
        (
            'logger.info("Deleted test credential with ID \'%s\'", "literal")',
            "\"Deleted test credential with ID '%s'\"",
        ),
    ],
)
def testIsNonSecretLoggerCredentialDisclosure_whenSecretMayBeLogged_returnsFalse(
    lines: str,
    format_string: str,
) -> None:
    vulnerability = _logger_credential_disclosure_vulnerability(
        lines, format_string=format_string
    )

    assert utils.is_non_secret_logger_credential_disclosure(vulnerability) is False


def testIsNonSecretLoggerCredentialDisclosure_whenOtherRule_returnsFalse() -> None:
    vulnerability = _logger_credential_disclosure_vulnerability(
        DELETE_CREDENTIAL_ID_FP_LINES,
        format_string=DELETE_CREDENTIAL_ID_FP_FORMAT_STRING,
        check_id="python.lang.security.audit.some-other-rule",
    )

    assert utils.is_non_secret_logger_credential_disclosure(vulnerability) is False


def testIsNonSecretLoggerCredentialDisclosure_whenLinesCannotBeParsed_returnsFalse() -> (
    None
):
    vulnerability = _logger_credential_disclosure_vulnerability(
        "not a valid python statement (",
        format_string=DELETE_CREDENTIAL_ID_FP_FORMAT_STRING,
    )

    assert utils.is_non_secret_logger_credential_disclosure(vulnerability) is False


@pytest.mark.parametrize(
    ("lines", "format_string"),
    [
        (DELETE_CREDENTIAL_ID_FP_LINES, DELETE_CREDENTIAL_ID_FP_FORMAT_STRING),
        (DELETED_CREDENTIAL_ID_FP_LINES, DELETED_CREDENTIAL_ID_FP_FORMAT_STRING),
        (ACCESS_TOKEN_REFUSED_FP_LINES, ACCESS_TOKEN_REFUSED_FP_FORMAT_STRING),
    ],
)
def testParseResults_whenLoggerCredentialFindingLogsNonSecretValues_suppressesFinding(
    lines: str,
    format_string: str,
) -> None:
    json_output = {
        "results": [
            _logger_credential_disclosure_vulnerability(
                lines, format_string=format_string
            )
        ],
        "path": "logger.py",
    }

    assert list(utils.parse_results(json_output)) == []


_POSTMESSAGE_ORIGIN_VALIDATION_CHECK_ID = (
    "javascript.browser.security.insufficient-postmessage-origin-validation."
    "insufficient-postmessage-origin-validation"
)


def _postmessage_origin_vulnerability(
    lines: str,
    *,
    check_id: str = _POSTMESSAGE_ORIGIN_VALIDATION_CHECK_ID,
) -> dict[str, Any]:
    """Build a semgrep finding for the postmessage-origin-validation rule."""
    return {
        "check_id": check_id,
        "start": {"line": 85, "col": 1},
        "extra": {
            "message": "No validation of origin is done by the addEventListener API.",
            "lines": lines,
            "metadata": {
                "technology": ["browser"],
                "impact": "LOW",
                "references": [],
            },
            "fix": "",
        },
        "path": "/code/static_ad_volume.js",
    }


SCOPED_SDK_MUTE_HANDLER_LINES = """window.addEventListener("message", event => {
    const data = event.data;
    if (typeof data === "object" && data !== null && data.command === "nimbusMute" && typeof data.muted === "boolean") {
        window.nimbus.muted = data.muted;
        event.stopImmediatePropagation()
    }
});"""


TELEMETRY_LOG_LISTENER_LINES = """}(), window.apsOmsdkLogs = [], window.addEventListener("message", function(e) {
                            e.data && e.data.hasOwnProperty("apsOmsdkLog") && window.apsOmsdkLogs.push(e.data.apsOmsdkLog)
                        }), R && O) ! function() {"""


def testIsTelemetryListener_whenInMemoryLogListener_returnsTrue() -> None:
    """A message listener that only appends message data to an in-memory array is benign."""
    vulnerability = _postmessage_origin_vulnerability(TELEMETRY_LOG_LISTENER_LINES)

    assert (
        utils.is_telemetry_listener_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is True
    )


def testParseResults_whenInMemoryLogListener_emitsNoVulnerability() -> None:
    """The in-memory log listener FP is suppressed end to end."""
    json_output = {
        "path": "/code/dtb-m.js",
        "results": [_postmessage_origin_vulnerability(TELEMETRY_LOG_LISTENER_LINES)],
    }

    assert list(utils.parse_results(json_output)) == []


def testIsTelemetryListener_whenDataReachesSink_returnsFalse() -> None:
    """A handler writing message data into the DOM is still reported."""
    lines = """window.addEventListener("message", function(e) {
    e.data && e.data.hasOwnProperty("apsOmsdkLog") && document.getElementById("log").innerHTML = e.data.apsOmsdkLog;
});"""
    vulnerability = _postmessage_origin_vulnerability(lines)

    assert (
        utils.is_telemetry_listener_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testParseResults_whenTelemetryHandlerAlsoReachesSink_stillEmitsVulnerability() -> (
    None
):
    """A genuine postmessage XSS handler is still reported."""
    lines = """window.addEventListener("message", function(e) {
    e.data && e.data.hasOwnProperty("apsOmsdkLog") && document.getElementById("log").innerHTML = e.data.apsOmsdkLog;
});"""
    json_output = {
        "path": "/code/app.js",
        "results": [_postmessage_origin_vulnerability(lines)],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Insufficient Postmessage Origin Validation"


def testIsTelemetryListener_whenOtherRule_returnsFalse() -> None:
    """The filter never suppresses a different check id."""
    vulnerability = _postmessage_origin_vulnerability(
        TELEMETRY_LOG_LISTENER_LINES,
        check_id="javascript.browser.security.eval-detected.eval-detected",
    )

    assert (
        utils.is_telemetry_listener_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testIsTelemetryListener_whenLinesMissing_returnsFalse() -> None:
    """A finding without matched lines is never suppressed."""
    vulnerability = {"check_id": _POSTMESSAGE_ORIGIN_VALIDATION_CHECK_ID}

    assert (
        utils.is_telemetry_listener_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


@pytest.mark.parametrize(
    "sink",
    [
        'document.getElementById("log").innerHTML = e.data.apsOmsdkLog;',
        'element["innerHTML"] = e.data.apsOmsdkLog;',
        'element["outerHTML"] = e.data.apsOmsdkLog;',
        'element["srcdoc"] = e.data.html;',
        'element["src"] = e.data.url;',
        'element["href"] = e.data.url;',
        "link.href = e.data.url;",
        "element.innerHTML += e.data.apsOmsdkLog;",
        'element["innerHTML"] += e.data.apsOmsdkLog;',
        'element["srcdoc"] ||= e.data.html;',
        "link.href ??= e.data.url;",
        "window.location += e.data.url;",
        "eval(e.data.apsOmsdkLog);",
        "document.write(e.data.apsOmsdkLog);",
        "window.location.href = e.data.url;",
        "window.location = e.data.url;",
        "document.location = e.data.url;",
        "location.assign(e.data.url);",
        "location.replace(e.data.url);",
        'element.insertAdjacentHTML("beforeend", e.data.apsOmsdkLog);',
        '$("#out").append(e.data.apsOmsdkLog);',
        '$("#out").prepend(e.data.apsOmsdkLog);',
        '$("#out").after(e.data.apsOmsdkLog);',
        '$("#out").before(e.data.apsOmsdkLog);',
        '$("#out").wrap(e.data.apsOmsdkLog);',
        '$("#out").replaceWith(e.data.apsOmsdkLog);',
        "document.body.appendChild(e.data.node);",
        "document.body.insertBefore(e.data.node, anchor);",
        'document.body.insertAdjacentElement("afterbegin", el);',
        'document.body.insertAdjacentText("afterbegin", e.data.text);',
        "frame.src = e.data.url;",
        "setTimeout(e.data.apsOmsdkLog, 0);",
        "Function(e.data.apsOmsdkLog)();",
        "new Function(e.data.apsOmsdkLog)();",
        'element.setAttribute("src", e.data.url);',
        "window.open(e.data.url);",
    ],
)
def testParseResults_whenTelemetryHandlerAlsoReachesSink_keepsFinding(
    sink: str,
) -> None:
    lines = (
        'window.addEventListener("message", function(e) {\n'
        '    e.data && e.data.hasOwnProperty("apsOmsdkLog") && '
        "window.apsOmsdkLogs.push(e.data.apsOmsdkLog);\n"
        f"    {sink}\n"
        "});"
    )
    result = list(
        utils.parse_results(
            {
                "path": "/code/app.js",
                "results": [_postmessage_origin_vulnerability(lines)],
            }
        )
    )

    assert len(result) == 1
    assert result[0].entry.title == "Insufficient Postmessage Origin Validation"


def testIsScopedMessageHandler_whenScopedSdkMuteHandler_returnsTrue() -> None:
    """A message handler scoped to a fixed command that only toggles a mute flag is benign."""
    vulnerability = _postmessage_origin_vulnerability(SCOPED_SDK_MUTE_HANDLER_LINES)

    assert (
        utils.is_scoped_message_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is True
    )


def testParseResults_whenScopedSdkMuteHandler_emitsNoVulnerability() -> None:
    """The scoped SDK mute handler FP is suppressed end to end."""
    json_output = {
        "path": "/code/static_ad_volume.js",
        "results": [_postmessage_origin_vulnerability(SCOPED_SDK_MUTE_HANDLER_LINES)],
    }

    assert list(utils.parse_results(json_output)) == []


def testIsScopedMessageHandler_whenDataReachesSink_returnsFalse() -> None:
    """A handler writing message data into the DOM without any guard is still reported."""
    lines = """window.addEventListener("message", event => {
    document.getElementById("content").innerHTML = event.data.html;
});"""
    vulnerability = _postmessage_origin_vulnerability(lines)

    assert (
        utils.is_scoped_message_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testParseResults_whenDataReachesSink_stillEmitsVulnerability() -> None:
    """A genuine postmessage XSS handler is still reported."""
    lines = """window.addEventListener("message", event => {
    document.getElementById("content").innerHTML = event.data.html;
});"""
    json_output = {
        "path": "/code/app.js",
        "results": [_postmessage_origin_vulnerability(lines)],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Insufficient Postmessage Origin Validation"


def testIsScopedMessageHandler_whenCommandGuardButNavigation_returnsFalse() -> None:
    """A command-guarded handler that navigates from message data is still reported."""
    lines = """window.addEventListener("message", event => {
    if (event.data.command === "loadUrl") {
        window.location = event.data.url;
    }
});"""
    vulnerability = _postmessage_origin_vulnerability(lines)

    assert (
        utils.is_scoped_message_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testIsScopedMessageHandler_whenOtherRule_returnsFalse() -> None:
    """The filter never suppresses a different check id."""
    vulnerability = _postmessage_origin_vulnerability(
        SCOPED_SDK_MUTE_HANDLER_LINES,
        check_id="javascript.browser.security.eval-detected.eval-detected",
    )

    assert (
        utils.is_scoped_message_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testIsScopedMessageHandler_whenLinesMissing_returnsFalse() -> None:
    """A finding without matched lines is never suppressed."""
    vulnerability = {"check_id": _POSTMESSAGE_ORIGIN_VALIDATION_CHECK_ID}

    assert (
        utils.is_scoped_message_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


@pytest.mark.parametrize(
    "sink",
    [
        'document.getElementById("ad").innerHTML = data.html;',
        "eval(data.code);",
        "document.write(data.html);",
        "window.location.href = data.url;",
        "window.location = data.url;",
        'element.insertAdjacentHTML("beforeend", data.html);',
        "frame.src = data.url;",
        "link.href = data.url;",
        'element["innerHTML"] = data.html;',
        'element.setAttribute("src", data.url);',
        "setTimeout(data.code, 0);",
        "Function(data.code)();",
        "frame.srcdoc = data.html;",
        "window.open(data.url);",
        "$('#ad').html(data.html);",
        "handleMessage(data);",
    ],
)
def testParseResults_whenMuteHandlerAlsoContainsSink_keepsFinding(sink: str) -> None:
    lines = SCOPED_SDK_MUTE_HANDLER_LINES.replace(
        "window.nimbus.muted = data.muted;",
        f"window.nimbus.muted = data.muted;\n{sink}",
    )
    result = list(
        utils.parse_results(
            {
                "path": "/code/app.js",
                "results": [_postmessage_origin_vulnerability(lines)],
            }
        )
    )

    assert len(result) == 1
    assert result[0].entry.title == "Insufficient Postmessage Origin Validation"


_WILDCARD_POSTMESSAGE_CHECK_ID = (
    "javascript.browser.security.wildcard-postmessage-configuration."
    "wildcard-postmessage-configuration"
)


def _wildcard_postmessage_vulnerability(
    lines: str,
    *,
    check_id: str = _WILDCARD_POSTMESSAGE_CHECK_ID,
) -> dict[str, Any]:
    """Build a semgrep finding for the wildcard-postmessage-configuration rule."""
    return {
        "check_id": check_id,
        "start": {"line": 1, "col": 1},
        "end": {"line": 1, "col": len(lines.encode("utf-8")) + 1},
        "extra": {
            "message": (
                'The target origin of the window.postMessage() API is set to "*".'
            ),
            "lines": lines,
            "metadata": {
                "technology": ["browser"],
                "impact": "MEDIUM",
                "references": [],
            },
            "fix": "",
        },
        "path": "/code/clevertap.js",
    }


def testIsConstantPayloadWildcardPostmessage_whenLiteralPayload_returnsTrue() -> None:
    """A postMessage with a constant string-literal payload is benign."""
    vulnerability = _wildcard_postmessage_vulnerability('i.postMessage("ready", "*");')

    assert utils.is_constant_payload_wildcard_postmessage(vulnerability) is True


def testIsConstantPayloadWildcardPostmessage_whenSingleQuotedLiteral_returnsTrue() -> (
    None
):
    """Single-quoted literal payloads are also suppressed."""
    vulnerability = _wildcard_postmessage_vulnerability(
        "parent.postMessage('ready', '*');"
    )

    assert utils.is_constant_payload_wildcard_postmessage(vulnerability) is True


def testParseResults_whenLiteralWildcardPostMessage_emitsNoVulnerability() -> None:
    """The literal 'ready' handshake FP is suppressed end to end."""
    json_output = {
        "path": "/code/clevertap.js",
        "results": [
            _wildcard_postmessage_vulnerability('i.postMessage("ready", "*");')
        ],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "lines",
    [
        'target.postMessage(data, "*");',
        'window.parent.postMessage(JSON.stringify(payload), "*");',
        'iframe.contentWindow.postMessage({type: "close"}, "*");',
        'target.postMessage(userInput, "*");',
        'receiver.postMessage(`template ${value}`, "*");',
    ],
)
def testIsConstantPayloadWildcardPostmessage_whenDynamicPayload_returnsFalse(
    lines: str,
) -> None:
    """A dynamic payload is a genuine disclosure candidate and stays reported."""
    vulnerability = _wildcard_postmessage_vulnerability(lines)

    assert utils.is_constant_payload_wildcard_postmessage(vulnerability) is False


@pytest.mark.parametrize(
    "lines",
    [
        'target.postMessage(data, "*");',
        'window.parent.postMessage(JSON.stringify(payload), "*");',
        'iframe.contentWindow.postMessage({type: "close"}, "*");',
    ],
)
def testParseResults_whenDynamicWildcardPostMessage_keepsFinding(lines: str) -> None:
    """A genuine dynamic wildcard postMessage is still reported."""
    result = list(
        utils.parse_results(
            {
                "path": "/code/app.js",
                "results": [_wildcard_postmessage_vulnerability(lines)],
            }
        )
    )

    assert len(result) == 1
    assert result[0].entry.title == "Wildcard Postmessage Configuration"


def testIsConstantPayloadWildcardPostmessage_whenOtherRule_returnsFalse() -> None:
    """The filter never suppresses a different check id."""
    vulnerability = _wildcard_postmessage_vulnerability(
        'i.postMessage("ready", "*");',
        check_id="javascript.browser.security.eval-detected.eval-detected",
    )

    assert utils.is_constant_payload_wildcard_postmessage(vulnerability) is False


def testIsConstantPayloadWildcardPostmessage_whenLinesMissing_returnsFalse() -> None:
    """A finding without matched lines is never suppressed."""
    vulnerability = {"check_id": _WILDCARD_POSTMESSAGE_CHECK_ID}

    assert utils.is_constant_payload_wildcard_postmessage(vulnerability) is False


@pytest.mark.parametrize(
    "lines",
    [
        'i.postMessage("ready", "*");target.postMessage(authToken, "*");',
        '// i.postMessage("ready", "*")\ntarget.postMessage(authToken, "*");',
    ],
)
def testParseResults_whenBenignCallOutsideDynamicMatch_keepsFinding(lines: str) -> None:
    """A benign call elsewhere in the excerpt cannot mute the matched sink."""
    vulnerability = _wildcard_postmessage_vulnerability(lines)
    matched = 'target.postMessage(authToken, "*")'
    last_line = lines.splitlines()[-1]
    column = last_line.index(matched) + 1
    vulnerability["start"] = {"line": len(lines.splitlines()), "col": column}
    vulnerability["end"] = {
        "line": len(lines.splitlines()),
        "col": column + len(matched),
    }

    result = list(
        utils.parse_results({"path": "/code/app.js", "results": [vulnerability]})
    )

    assert len(result) == 1


def testParseResults_whenLiteralMatchHasNoEnd_keepsFinding() -> None:
    """Missing match bounds cannot establish that the literal belongs to the finding."""
    vulnerability = _wildcard_postmessage_vulnerability('i.postMessage("ready", "*");')
    vulnerability.pop("end", None)

    result = list(
        utils.parse_results({"path": "/code/app.js", "results": [vulnerability]})
    )

    assert len(result) == 1


def testParseResults_whenLiteralMessageTransfersPort_keepsFinding() -> None:
    """A literal message can still transfer a channel capability to another origin."""
    vulnerability = _wildcard_postmessage_vulnerability(
        'target.postMessage("ready", "*", [channel.port2]);'
    )

    result = list(
        utils.parse_results({"path": "/code/app.js", "results": [vulnerability]})
    )

    assert len(result) == 1


def testParseResults_whenLiteralMatchFollowsUnicodePrefix_suppressesFinding() -> None:
    """Semgrep columns count UTF-8 bytes rather than Python characters."""
    prefix = 'const label="é";'
    matched = 'i.postMessage("ready", "*")'
    vulnerability = _wildcard_postmessage_vulnerability(prefix + matched + ";")
    column = len(prefix.encode("utf-8")) + 1
    vulnerability["start"] = {"line": 1, "col": column}
    vulnerability["end"] = {"line": 1, "col": column + len(matched)}

    result = list(
        utils.parse_results({"path": "/code/app.js", "results": [vulnerability]})
    )

    assert len(result) == 0


UNSAFE_FORMAT_STRING_CHECK_ID = (
    "javascript.lang.security.audit.unsafe-formatstring.unsafe-formatstring"
)

# Exact sink line from the cordova-background-geolocation-lt plugin FP.
CONSOLE_LOG_FORMAT_STRING_LINES = (
    "console.log('- ' + method + '(' + params + ') - ' + type + ': ', result);"
)


def _unsafe_format_string_vulnerability(
    lines: str,
    *,
    check_id: str = UNSAFE_FORMAT_STRING_CHECK_ID,
) -> dict[str, Any]:
    """Build a semgrep finding for the unsafe-formatstring rule."""
    return {
        "check_id": check_id,
        "start": {"line": 1, "col": 1},
        "end": {"line": 1, "col": len(lines.encode("utf-8")) + 1},
        "extra": {
            "message": "Detected string concatenation with a non-literal variable in a "
            "util.format / console.log function. If an attacker injects a format "
            "specifier in the string, it will forge the log message.",
            "lines": lines,
            "metadata": {
                "technology": ["javascript"],
                "impact": "LOW",
                "references": [],
            },
            "fix": "",
        },
        "path": "/code/assets/www/plugins/cordova-background-geolocation-lt/"
        "www/BackgroundGeolocation.js",
    }


def testIsBrowserConsoleLog_whenConsoleLogSink_returnsTrue() -> None:
    """A browser console.log string-concatenation sink is the benign shape."""
    vulnerability = _unsafe_format_string_vulnerability(CONSOLE_LOG_FORMAT_STRING_LINES)

    assert utils.is_browser_console_log_unsafe_format_string(vulnerability) is True


def testIsBrowserConsoleLog_whenConsoleWarnSink_returnsTrue() -> None:
    """Any console.$LOG sink (not only console.log) is the benign shape."""
    vulnerability = _unsafe_format_string_vulnerability(
        "console.warn('- ' + method + ':', result);"
    )

    assert utils.is_browser_console_log_unsafe_format_string(vulnerability) is True


def testParseResults_whenConsoleLogSink_suppressesFinding() -> None:
    """The browser console.log format-string FP is suppressed end to end."""
    json_output = {
        "path": "/code/BackgroundGeolocation.js",
        "results": [
            _unsafe_format_string_vulnerability(CONSOLE_LOG_FORMAT_STRING_LINES)
        ],
    }

    assert list(utils.parse_results(json_output, package_name="com.example.app")) == []


def testIsBrowserConsoleLog_whenUtilFormatSink_returnsFalse() -> None:
    """The server-side util.format sink is the genuinely relevant case."""
    vulnerability = _unsafe_format_string_vulnerability("return util.format(logs, ip);")

    assert utils.is_browser_console_log_unsafe_format_string(vulnerability) is False


def testParseResults_whenUtilFormatSink_keepsFinding() -> None:
    """A util.format finding is still reported."""
    json_output = {
        "path": "/code/server.js",
        "results": [
            _unsafe_format_string_vulnerability("return util.format(logs, ip);")
        ],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Unsafe Formatstring"


def testIsBrowserConsoleLog_whenOtherRule_returnsFalse() -> None:
    """The filter never suppresses a different check id."""
    vulnerability = _unsafe_format_string_vulnerability(
        CONSOLE_LOG_FORMAT_STRING_LINES,
        check_id="javascript.browser.security.eval-detected.eval-detected",
    )

    assert utils.is_browser_console_log_unsafe_format_string(vulnerability) is False


def testIsBrowserConsoleLog_whenLinesMissing_returnsFalse() -> None:
    """A finding without matched lines is never suppressed."""
    vulnerability = {"check_id": UNSAFE_FORMAT_STRING_CHECK_ID}

    assert utils.is_browser_console_log_unsafe_format_string(vulnerability) is False


@pytest.mark.parametrize(
    "prefix", ["console.log('benign');", "/* console.log('benign') */"]
)
def testParseResults_whenConsoleCallOutsideUtilFormatMatch_keepsFinding(
    prefix: str,
) -> None:
    """An unrelated console call on a minified line cannot mute util.format."""
    matched = "util.format(logs, ip)"
    lines = prefix + matched + ";"
    vulnerability = _unsafe_format_string_vulnerability(lines)
    column = len(prefix) + 1
    vulnerability["start"] = {"line": 1, "col": column}
    vulnerability["end"] = {"line": 1, "col": column + len(matched)}

    result = list(
        utils.parse_results(
            {"path": "/code/server.js", "results": [vulnerability]},
            package_name="com.example.app",
        )
    )

    assert len(result) == 1


def testParseResults_whenConsoleMatchHasNoEnd_keepsFinding() -> None:
    """Missing match bounds cannot prove that the console call is the reported sink."""
    vulnerability = _unsafe_format_string_vulnerability(CONSOLE_LOG_FORMAT_STRING_LINES)
    vulnerability.pop("end", None)

    result = list(
        utils.parse_results(
            {"path": "/code/app.js", "results": [vulnerability]},
            package_name="com.example.app",
        )
    )

    assert len(result) == 1


def testParseResults_whenConsoleSinkHasNoMobileContext_keepsFinding() -> None:
    """A repository console sink can affect server logs and remains reportable."""
    vulnerability = _unsafe_format_string_vulnerability(CONSOLE_LOG_FORMAT_STRING_LINES)

    result = list(
        utils.parse_results({"path": "/code/server.js", "results": [vulnerability]})
    )

    assert len(result) == 1


# GitHub Actions workflow YAML (`.github/workflows/*.yml`) is CI build
# configuration, not application runtime source. A source-code rule matching a
# code snippet embedded in a workflow file reports a non-deployable construct, so
# only the confirmed express-sequelize-injection rule is suppressed there.
EXPRESS_SEQUELIZE_INJECTION_LINES = (
    "models.sequelize.query(\"SELECT * FROM Products WHERE ((name LIKE '%'+criteria+"
    "'%' OR description LIKE '%'+criteria+'%') AND deletedAt IS NULL) ORDER BY name\")"
)


def _ci_workflow_vulnerability(
    path: str,
    *,
    check_id: str = ("javascript.sequelize.security.audit.express-sequelize-injection"),
) -> dict[str, Any]:
    """Build a semgrep finding located at the given path."""
    lines = EXPRESS_SEQUELIZE_INJECTION_LINES
    return {
        "check_id": check_id,
        "start": {"line": 5, "col": 28},
        "end": {"line": 5, "col": len(lines.encode("utf-8")) + 28},
        "extra": {
            "message": "Detected a sequelize statement that is tainted by user-input.",
            "lines": lines,
            "metadata": {
                "technology": ["express"],
                "impact": "HIGH",
                "references": [],
            },
            "fix": "",
        },
        "path": path,
    }


def testIsCiWorkflowPathFinding_whenAbsoluteWorkflowPath_returnsTrue() -> None:
    """An absolute path under .github/workflows/ is the CI-config shape."""
    vulnerability = _ci_workflow_vulnerability(
        "/code/juice-shop_7fa89157baf0e75ba9147baf7c467eb719fba13d/"
        ".github/workflows/Ostorlab_SAST.yml"
    )

    assert utils.is_ci_workflow_path_finding(vulnerability) is True


def testIsCiWorkflowPathFinding_whenRelativeWorkflowPath_returnsTrue() -> None:
    """A relative .github/workflows/ path is also suppressed."""
    vulnerability = _ci_workflow_vulnerability(".github/workflows/Ostorlab_SAST.yml")

    assert utils.is_ci_workflow_path_finding(vulnerability) is True


def testIsCiWorkflowPathFinding_whenRuntimeSourcePath_returnsFalse() -> None:
    """A real runtime source file stays reportable."""
    vulnerability = _ci_workflow_vulnerability("routes/search.ts")

    assert utils.is_ci_workflow_path_finding(vulnerability) is False


def testIsCiWorkflowPathFinding_whenPathMissing_returnsFalse() -> None:
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _ci_workflow_vulnerability("routes/search.ts")
    vulnerability["path"] = ""

    assert utils.is_ci_workflow_path_finding(vulnerability) is False


def testParseResults_whenWorkflowPath_suppressesFinding() -> None:
    """The SQL-concatenation fixture in a workflow file is suppressed end to end."""
    json_output = {
        "path": "/code/juice-shop_7fa89157baf0e75ba9147baf7c467eb719fba13d",
        "results": [
            _ci_workflow_vulnerability(
                "/code/juice-shop_7fa89157baf0e75ba9147baf7c467eb719fba13d/"
                ".github/workflows/Ostorlab_SAST.yml"
            )
        ],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenRuntimeSourcePath_keepsFinding() -> None:
    """A genuine finding in a runtime source file is still reported."""
    json_output = {
        "path": "/code/juice-shop_7fa89157baf0e75ba9147baf7c467eb719fba13d",
        "results": [_ci_workflow_vulnerability("routes/search.ts")],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Express Sequelize Injection"


@pytest.mark.parametrize(
    "check_id",
    [
        "yaml.github-actions.security.run-shell-injection.run-shell-injection",
        "yaml.github-actions.security.pull-request-target.pull-request-target",
        "yaml.github-actions.security.allowed-permissions.allowed-permissions",
        "generic.secrets.security.detected-private-key.detected-private-key",
        "javascript.browser.security.some-other-rule",
        "unknown-express-sequelize-injection",
        "",
    ],
)
def testParseResults_whenWorkflowSecurityOrUnknownRule_keepsFinding(
    check_id: str,
) -> None:
    """Workflow security, secrets and unknown rules must remain reportable."""
    vulnerability = _ci_workflow_vulnerability(
        ".github/workflows/build.yml", check_id=check_id
    )

    result = list(utils.parse_results({"results": [vulnerability]}))

    assert len(result) == 1


@pytest.mark.parametrize(
    ("lines", "expected_code_location"),
    [
        (
            "    cursor.execute(query % user_id)\n    conn.commit()\n",
            "cursor.execute(query % user_id)",
        ),
        ("   \n", None),
        ("x" * (utils.LINE_SIZE_MAX + 1), "x" * utils.LINE_SIZE_MAX),
    ],
)
def testParseResults_whenRepositoryFinding_addsFirstMatchedLineAsCodeLocation(
    lines: str, expected_code_location: str | None
) -> None:
    """The first matched line locates the code of the finding in its file."""
    json_output = {
        "results": [
            {
                "check_id": "python.lang.security.audit.formatted-sql-query",
                "path": "api/users.py",
                "start": {"line": 10, "col": 1},
                "end": {"line": 11, "col": 18},
                "extra": {
                    "message": "Detected possible formatted SQL query.",
                    "metadata": {"impact": "HIGH"},
                    "lines": lines,
                },
            }
        ]
    }

    vulnerability = next(
        utils.parse_results(
            json_output,
            repository_url="https://github.com/org/repo.git",
            commit_hash="a" * 40,
        )
    )

    assert vulnerability.vulnerability_location is not None
    code_locations = [
        metadata.value
        for metadata in vulnerability.vulnerability_location.metadata
        if metadata.metadata_type == vulnerability_mixin.MetadataType.CODE_LOCATION
    ]
    assert code_locations == (
        [expected_code_location] if expected_code_location is not None else []
    )


def testIsCiWorkflowPathFinding_whenRuleMissing_returnsFalse() -> None:
    """A workflow path alone does not prove a finding is benign."""
    vulnerability = _ci_workflow_vulnerability(".github/workflows/build.yml")
    del vulnerability["check_id"]

    assert utils.is_ci_workflow_path_finding(vulnerability) is False


# The JDK bundles its Nashorn JavaScript engine as resource files shipped with
# the runtime, for example `org/openjdk/nashorn/internal/runtime/resources/parser.js`
# (the engine's own regex-literal parser). The upstream eval-detected rule flags
# every non-constant eval(...) call, so an eval inside these engine internals is
# framework code reported as an application code-injection sink. Only that rule is
# suppressed there; application eval() and other rules stay reportable.
EVAL_DETECTED_LINES = "return value.startsWith('/') ? eval(value) : value.substring(1);"


def _eval_detected_vulnerability(
    path: str,
    *,
    check_id: str = "javascript.browser.security.eval-detected.eval-detected",
) -> dict[str, Any]:
    """Build a semgrep eval-detected finding located at the given path."""
    lines = EVAL_DETECTED_LINES
    return {
        "check_id": check_id,
        "start": {"line": 59, "col": 48},
        "end": {"line": 59, "col": len(lines.encode("utf-8")) + 48},
        "extra": {
            "message": (
                "Detected the use of eval(). eval() can be dangerous if used "
                "to evaluate dynamic content."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["browser"],
                "impact": "MEDIUM",
                "references": [],
            },
            "fix": "",
        },
        "path": path,
    }


def testIsNashornEngineResourceEvalDetected_whenNashornParserPath_returnsTrue() -> None:
    """A Nashorn engine parser resource is the bundled-framework shape."""
    vulnerability = _eval_detected_vulnerability(
        "org/openjdk/nashorn/internal/runtime/resources/parser.js"
    )

    assert utils.is_nashorn_engine_resource_eval_detected(
        vulnerability, "org/openjdk/nashorn/internal/runtime/resources/parser.js"
    )


def testIsNashornEngineResourceEvalDetected_whenPrefixedNashornPath_returnsTrue() -> (
    None
):
    """A path-prefixed Nashorn engine resource is still suppressed."""
    vulnerability = _eval_detected_vulnerability(
        "org/openjdk/nashorn/internal/runtime/resources/parser.js"
    )

    assert utils.is_nashorn_engine_resource_eval_detected(
        vulnerability,
        "/code/com.abnamro.nl.mobile.payments.dev/org/openjdk/nashorn/internal/runtime/resources/parser.js",
    )


def testIsNashornEngineResourceEvalDetected_whenApplicationPath_returnsFalse() -> None:
    """An application eval outside the engine resources stays reportable."""
    vulnerability = _eval_detected_vulnerability("assets/www/app.js")

    assert (
        utils.is_nashorn_engine_resource_eval_detected(
            vulnerability, "assets/www/app.js"
        )
        is False
    )


def testIsNashornEngineResourceEvalDetected_whenOtherRule_returnsFalse() -> None:
    """Only the eval-detected rule is suppressed inside the engine resources."""
    vulnerability = _eval_detected_vulnerability(
        "org/openjdk/nashorn/internal/runtime/resources/parser.js",
        check_id="javascript.browser.security.some-other-rule",
    )

    assert (
        utils.is_nashorn_engine_resource_eval_detected(
            vulnerability, "org/openjdk/nashorn/internal/runtime/resources/parser.js"
        )
        is False
    )


def testParseResults_whenNashornEngineResource_suppressesFinding() -> None:
    """The Nashorn parser resource eval is suppressed end to end."""
    json_output = {
        "path": "org/openjdk/nashorn/internal/runtime/resources/parser.js",
        "results": [
            _eval_detected_vulnerability(
                "org/openjdk/nashorn/internal/runtime/resources/parser.js"
            )
        ],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenApplicationEval_keepsFinding() -> None:
    """A genuine application eval is still reported."""
    json_output = {
        "path": "assets/www/app.js",
        "results": [_eval_detected_vulnerability("assets/www/app.js")],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Eval Detected"


@pytest.mark.parametrize(
    "check_id",
    [
        "javascript.browser.security.incomplete-sanitization.incomplete-sanitization",
        "javascript.express.security.audit.remote-property-injection",
        "javascript.browser.security.detect-eval-with-expression.detect-eval-with-expression",
        "",
    ],
)
def testParseResults_whenNashornResourceOtherRule_keepsFinding(check_id: str) -> None:
    """Non-eval-detected rules in the engine resources remain reportable."""
    vulnerability = _eval_detected_vulnerability(
        "org/openjdk/nashorn/internal/runtime/resources/parser.js",
        check_id=check_id,
    )

    result = list(utils.parse_results({"results": [vulnerability]}))

    assert len(result) == 1


def testParseResults_whenNashornResourceAndMobileContext_suppressesFinding() -> None:
    """The mobile scan shape (path on the top-level output) is suppressed."""
    json_output = {
        "path": "org/openjdk/nashorn/internal/runtime/resources/parser.js",
        "results": [
            {**_eval_detected_vulnerability("/tmp/tmpza6g8qu0.js")},
        ],
    }

    assert (
        list(
            utils.parse_results(
                json_output, package_name="com.abnamro.nl.mobile.payments.dev"
            )
        )
        == []
    )


# Google's Firebase Instance ID (firebase-iid) SDK bundled inside apps ships its
# own RSA key-pair setup under `com/google/firebase/iid/`: the obfuscated class
# calls KeyPairGenerator.getInstance("RSA") and then initialize(2048) for the
# device-token registration key. The upstream weak-rsa rule flags every RSA
# initialize() below 3072 bits, so the SDK's bundled key creation is reported as
# if the application had chosen a weak key size. Only that rule is suppressed
# inside the Firebase IID SDK package path; application RSA key generation and
# every other rule stay reportable.
WEAK_RSA_LINES = (
    'KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");\n'
    "            keyPairGenerator.initialize(2048);"
)


# pylint: disable=line-too-long
WEAK_RSA_CHECK_ID = "java.lang.security.audit.crypto.weak-rsa.use-of-weak-rsa-key"
# pylint: enable=line-too-long


def _weak_rsa_vulnerability(
    path: str,
    *,
    check_id: str = WEAK_RSA_CHECK_ID,
) -> dict[str, Any]:
    """Build a semgrep weak-rsa finding located at the given path."""
    lines = WEAK_RSA_LINES
    initialize_line = "            keyPairGenerator.initialize(2048);"
    start_col = 13
    return {
        "check_id": check_id,
        "start": {"line": 13, "col": start_col},
        "end": {
            "line": 13,
            "col": start_col + len(initialize_line.encode("utf-8")),
        },
        "extra": {
            "message": (
                "RSA keys should be at least 3072 bits; 2048-bit keys are only "
                "acceptable for legacy support. Plan a migration to post-quantum "
                "algorithms such as ML-KEM (key establishment) or ML-DSA "
                "(signatures)."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["java"],
                "impact": "MEDIUM",
                "references": [],
            },
            "fix": "",
        },
        "path": path,
    }


def testIsFirebaseIidWeakRsa_whenFirebaseIidPath_returnsTrue() -> None:
    """A finding in the Firebase IID SDK package is the bundled-SDK shape."""
    vulnerability = _weak_rsa_vulnerability("com/google/firebase/iid/C2443a.java")

    assert (
        utils.is_firebase_iid_weak_rsa(
            vulnerability, "com/google/firebase/iid/C2443a.java"
        )
        is True
    )


def testIsFirebaseIidWeakRsa_whenPrefixedFirebaseIidPath_returnsTrue() -> None:
    """A checkout-prefixed Firebase IID path is still suppressed."""
    vulnerability = _weak_rsa_vulnerability("com/google/firebase/iid/C2443a.java")

    assert (
        utils.is_firebase_iid_weak_rsa(
            vulnerability,
            "/code/iRecorder-Video-Recorder_1.0.3_APKPure-sources/com/google/firebase/iid/C2443a.java",
        )
        is True
    )


def testIsFirebaseIidWeakRsa_whenApplicationPath_returnsFalse() -> None:
    """An application RSA key file outside the SDK stays reportable."""
    vulnerability = _weak_rsa_vulnerability("src/com/example/KeyStore.java")

    assert (
        utils.is_firebase_iid_weak_rsa(vulnerability, "src/com/example/KeyStore.java")
        is False
    )


def testIsFirebaseIidWeakRsa_whenOtherRuleAtSdkPath_returnsFalse() -> None:
    """Only the weak-rsa rule is suppressed inside the SDK path."""
    vulnerability = _weak_rsa_vulnerability(
        "com/google/firebase/iid/C2443a.java",
        check_id=("java.lang.security.audit.crypto.rsa-no-padding.rsa-no-padding"),
    )

    assert (
        utils.is_firebase_iid_weak_rsa(
            vulnerability, "com/google/firebase/iid/C2443a.java"
        )
        is False
    )


def testIsFirebaseIidWeakRsa_whenPathMissing_returnsFalse() -> None:
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _weak_rsa_vulnerability("com/google/firebase/iid/C2443a.java")

    assert utils.is_firebase_iid_weak_rsa(vulnerability, "") is False


def testIsFirebaseIidWeakRsa_whenRuleMissing_returnsFalse() -> None:
    """A missing rule id is never suppressed."""
    vulnerability = _weak_rsa_vulnerability("com/google/firebase/iid/C2443a.java")
    del vulnerability["check_id"]

    assert (
        utils.is_firebase_iid_weak_rsa(
            vulnerability, "com/google/firebase/iid/C2443a.java"
        )
        is False
    )


def testParseResults_whenFirebaseIidWeakRsa_suppressesFinding() -> None:
    """The Firebase IID SDK weak-rsa fixture is suppressed end to end."""
    json_output = {
        "results": [_weak_rsa_vulnerability("com/google/firebase/iid/C2443a.java")],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenRepositoryArchiveFirebaseIid_suppressesFinding() -> None:
    """The repository-archive scan shape is suppressed end to end."""
    json_output = {
        "results": [
            _weak_rsa_vulnerability(
                "iRecorder-Video-Recorder_1.0.3_APKPure-sources/com/google/firebase/iid/C2443a.java"
            )
        ],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenApplicationWeakRsa_keepsFinding() -> None:
    """An application RSA key file still yields the weak-rsa finding."""
    json_output = {
        "results": [_weak_rsa_vulnerability("src/com/example/KeyStore.java")],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Use Of Weak Rsa Key"


@pytest.mark.parametrize(
    "check_id",
    [
        "java.lang.security.audit.crypto.rsa-no-padding.rsa-no-padding",
        "java.lang.security.audit.crypto.blowfish-insufficient-key-size.blowfish-insufficient-key-size",
        "java.lang.security.httpservlet-path-traversal.httpservlet-path-traversal",
        "unknown-weak-rsa-rule",
        "",
    ],
)
def testParseResults_whenFirebaseIidSdkOtherRule_keepsFinding(check_id: str) -> None:
    """Rules other than weak-rsa in the SDK path must remain reportable."""
    vulnerability = _weak_rsa_vulnerability(
        "com/google/firebase/iid/C2443a.java", check_id=check_id
    )

    result = list(utils.parse_results({"results": [vulnerability]}))

    assert len(result) == 1


def testParseResults_whenSameFindingOnTwoCommits_shouldKeepSameDnaAndCommitInLocation() -> (
    None
):
    """The DNA ignores the commit, so the same finding keeps its DNA across commits."""
    json_output: dict[str, Any] = {
        "results": [
            {
                "check_id": "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
                "path": "api/users.py",
                "start": {"line": 10, "col": 1},
                "end": {"line": 10, "col": 40},
                "extra": {
                    "message": "Detected possible formatted SQL query.",
                    "metadata": {"impact": "HIGH"},
                    "lines": "cursor.execute(query % user_id)",
                },
            }
        ]
    }

    first = next(
        utils.parse_results(
            json_output,
            repository_url="https://github.com/org/repo.git",
            commit_hash="a" * 40,
        )
    )
    second = next(
        utils.parse_results(
            json_output,
            repository_url="https://github.com/org/repo.git",
            commit_hash="b" * 40,
        )
    )

    assert first.vuln_dna == second.vuln_dna
    assert "commit_hash" not in first.vuln_dna
    assert first.vulnerability_location is not None
    repository = first.vulnerability_location.to_dict()["repository"]
    assert isinstance(repository, dict) and repository["commit_hash"] == "a" * 40


def testParseResults_whenFindingsAreInDifferentFiles_eachFindingKeepsItsOwnFile() -> (
    None
):
    finding = {
        "check_id": "python.lang.security.audit.eval-detected.eval-detected",
        "start": {"line": 3, "col": 1},
        "extra": {
            "message": "Detected the use of eval().",
            "metadata": {"impact": "MEDIUM", "technology": ["python"]},
            "lines": "eval(user_input)",
        },
    }
    json_output = {
        "results": [
            {**finding, "path": "src/first.py"},
            {**finding, "path": "src/second.py"},
        ]
    }

    vulnerabilities = list(
        utils.parse_results(
            json_output,
            repository_url="https://github.com/org/repo.git",
            commit_hash="abc123",
        )
    )

    file_paths = [
        vulnerability.vulnerability_location.to_dict()["metadata"][0]["value"]
        for vulnerability in vulnerabilities
        if vulnerability.vulnerability_location is not None
    ]
    assert file_paths == ["src/first.py", "src/second.py"]
    assert "`src/second.py`" in vulnerabilities[1].technical_detail
    assert vulnerabilities[0].vuln_dna != vulnerabilities[1].vuln_dna


CLOSE_IFRAME_HANDLER_LINES = """window.addEventListener("message", (event) => {
    console.log("Iframe received:", event.data);

    if (event.data === "CLOSE_IFRAME") {
        document.querySelector(".iframe_outer").style.display = "none";
        console.log("Iframe closed by child request");
    }
});"""


def testIsCloseIframeHandler_whenFixedCommandHidesIframe_returnsTrue() -> None:
    """A message listener that only hides an iframe on a fixed command is benign."""
    vulnerability = _postmessage_origin_vulnerability(CLOSE_IFRAME_HANDLER_LINES)

    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is True
    )


def testParseResults_whenCloseIframeHandler_emitsNoVulnerability() -> None:
    """The close-iframe listener FP is suppressed end to end."""
    json_output = {
        "path": "/code/dashboard.js",
        "results": [_postmessage_origin_vulnerability(CLOSE_IFRAME_HANDLER_LINES)],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "guard",
    [
        'if (event.data === "CLOSE_IFRAME") {',
        'if (event.data == "CLOSE_IFRAME") {',
        "if ('CLOSE_IFRAME' === event.data) {",
        'if (event.data !== "CLOSE_IFRAME") {',
    ],
)
def testIsCloseIframeHandler_whenConstantMessageGuard_returnsTrue(guard: str) -> None:
    """Any fixed string-literal comparison of the message data is the benign guard."""
    lines = CLOSE_IFRAME_HANDLER_LINES.replace(
        'if (event.data === "CLOSE_IFRAME") {', guard
    )
    vulnerability = _postmessage_origin_vulnerability(lines)

    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is True
    )


def testIsCloseIframeHandler_whenDataReachesSink_returnsFalse() -> None:
    """A handler writing message data into the DOM is still reported."""
    lines = """window.addEventListener("message", (event) => {
    if (event.data === "CLOSE_IFRAME") {
        document.querySelector(".iframe_outer").innerHTML = event.data.html;
    }
});"""
    vulnerability = _postmessage_origin_vulnerability(lines)

    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testIsCloseIframeHandler_whenUnrelatedGuardTogglesDisplay_returnsFalse() -> None:
    lines = """window.addEventListener("message", (event) => {
    if (config.data === "OPEN") {
        document.querySelector(".iframe_outer").style.display = "none";
    }
    document.querySelector("#out").innerHTML = event.data.value;
});"""
    vulnerability = _postmessage_origin_vulnerability(lines)
    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testIsCloseIframeHandler_whenUnrelatedGuardHasNoSink_returnsFalse() -> None:
    lines = """window.addEventListener("message", (event) => {
    if (config.data === "OPEN") {
        document.querySelector(".iframe_outer").style.display = "none";
    }
});"""
    vulnerability = _postmessage_origin_vulnerability(lines)
    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testIsCloseIframeHandler_whenDisplayOutsideGuard_returnsFalse() -> None:
    lines = """window.addEventListener("message", (event) => {
    if (event.data === "OPEN") { console.log("open"); }
    document.querySelector(".iframe_outer").style.display = "none";
});"""
    vulnerability = _postmessage_origin_vulnerability(lines)
    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testParseResults_whenCloseIframeHandlerReachesSink_emitsVulnerability() -> None:
    """A genuine postmessage XSS handler is still reported."""
    lines = """window.addEventListener("message", (event) => {
    if (event.data === "CLOSE_IFRAME") {
        document.querySelector(".iframe_outer").innerHTML = event.data.html;
    }
});"""
    json_output = {
        "path": "/code/app.js",
        "results": [_postmessage_origin_vulnerability(lines)],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Insufficient Postmessage Origin Validation"


def testIsCloseIframeHandler_whenDisplaySetFromData_returnsFalse() -> None:
    """A handler without a fixed-command guard stays reportable even when it hides UI."""
    lines = """window.addEventListener("message", (event) => {
    document.querySelector(".iframe_outer").style.display = event.data.display;
});"""
    vulnerability = _postmessage_origin_vulnerability(lines)

    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testIsCloseIframeHandler_whenOtherRule_returnsFalse() -> None:
    """The filter never suppresses a different check id."""
    vulnerability = _postmessage_origin_vulnerability(
        CLOSE_IFRAME_HANDLER_LINES,
        check_id="javascript.browser.security.eval-detected.eval-detected",
    )

    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


def testIsCloseIframeHandler_whenLinesMissing_returnsFalse() -> None:
    """A finding without matched lines is never suppressed."""
    vulnerability = {"check_id": _POSTMESSAGE_ORIGIN_VALIDATION_CHECK_ID}

    assert (
        utils.is_close_iframe_handler_insufficient_postmessage_origin_validation(
            vulnerability
        )
        is False
    )


@pytest.mark.parametrize(
    "sink",
    [
        'document.getElementById("log").innerHTML = e.data.apsOmsdkLog;',
        'element["innerHTML"] = e.data.apsOmsdkLog;',
        'element["outerHTML"] = e.data.apsOmsdkLog;',
        'element["srcdoc"] = e.data.html;',
        'element["src"] = e.data.url;',
        'element["href"] = e.data.url;',
        "link.href = e.data.url;",
        "element.innerHTML += e.data.apsOmsdkLog;",
        'element["innerHTML"] += e.data.apsOmsdkLog;',
        'element["srcdoc"] ||= e.data.html;',
        "link.href ??= e.data.url;",
        "window.location += e.data.url;",
        "eval(e.data.apsOmsdkLog);",
        "document.write(e.data.apsOmsdkLog);",
        "window.location.href = e.data.url;",
        "window.location = e.data.url;",
        "location = e.data.url;",
        "location.search = e.data.url;",
        "location.hash = e.data.url;",
        "parent.location = e.data.url;",
        "top.location.pathname = e.data.url;",
        "frame.contentWindow.location = e.data.url;",
        "document.cookie = e.data.cookie;",
        "document.location = e.data.url;",
        "location.assign(e.data.url);",
        "location.replace(e.data.url);",
        'element.insertAdjacentHTML("beforeend", e.data.apsOmsdkLog);',
        '$("#out").append(e.data.apsOmsdkLog);',
        '$("#out").prepend(e.data.apsOmsdkLog);',
        '$("#out").after(e.data.apsOmsdkLog);',
        '$("#out").before(e.data.apsOmsdkLog);',
        '$("#out").wrap(e.data.apsOmsdkLog);',
        '$("#out").replaceWith(e.data.apsOmsdkLog);',
        "document.body.appendChild(e.data.node);",
        "document.body.insertBefore(e.data.node, anchor);",
        'document.body.insertAdjacentElement("afterbegin", el);',
        'document.body.insertAdjacentText("afterbegin", e.data.text);',
        "frame.src = e.data.url;",
        "setTimeout(e.data.apsOmsdkLog, 0);",
        "Function(e.data.apsOmsdkLog)();",
        "new Function(e.data.apsOmsdkLog)();",
        'element.setAttribute("src", e.data.url);',
        "window.open(e.data.url);",
    ],
)
def testParseResults_whenCloseIframeHandlerAlsoContainsSink_keepsFinding(
    sink: str,
) -> None:
    lines = CLOSE_IFRAME_HANDLER_LINES.replace(
        'document.querySelector(".iframe_outer").style.display = "none";',
        f'document.querySelector(".iframe_outer").style.display = "none";\n    {sink}',
    )
    result = list(
        utils.parse_results(
            {
                "path": "/code/app.js",
                "results": [_postmessage_origin_vulnerability(lines)],
            }
        )
    )

    assert len(result) == 1
    assert result[0].entry.title == "Insufficient Postmessage Origin Validation"


_KNOWN_RULE_WITHOUT_FIX = "python.flask.security.audit.debug-enabled.debug-enabled"


def _finding_without_fix(check_id: str, *, fix: str | None = None) -> dict[str, Any]:
    """Build a finding for a rule, optionally carrying an autofix."""
    extra: dict[str, Any] = {
        "message": "Detected Flask app with debug=True.",
        "lines": "app.run(debug=True)",
        "metadata": {"technology": ["flask"], "impact": "MEDIUM", "references": []},
    }
    if fix is not None:
        extra["fix"] = fix
    return {
        "check_id": check_id,
        "path": "/code/app.py",
        "start": {"line": 3, "col": 1},
        "extra": extra,
    }


def testGetRecommendation_whenRuleHasFix_returnsFix() -> None:
    recommendation = utils.get_recommendation(_KNOWN_RULE_WITHOUT_FIX, "use_this()")

    assert recommendation == "use_this()"


@pytest.mark.parametrize("fix", ["", "   ", "\n"])
def testGetRecommendation_whenFixBlankAndRuleKnown_returnsAuthoredRecommendation(
    fix: str,
) -> None:
    recommendation = utils.get_recommendation(_KNOWN_RULE_WITHOUT_FIX, fix)

    assert len(recommendation) > 0
    assert recommendation == utils.load_rule_recommendations()[_KNOWN_RULE_WITHOUT_FIX]


def testGetRecommendation_whenFixBlankAndRuleUnknown_returnsEmptyString() -> None:
    recommendation = utils.get_recommendation("custom.rules.not-in-the-table", "")

    assert recommendation == ""


def testGetRecommendation_whenCheckIdIsNone_returnsEmptyString() -> None:
    assert utils.get_recommendation(None, "") == ""


def testGetRecommendation_whenFixIsNone_returnsAuthoredRecommendation() -> None:
    recommendation = utils.get_recommendation(_KNOWN_RULE_WITHOUT_FIX, None)

    assert recommendation == utils.load_rule_recommendations()[_KNOWN_RULE_WITHOUT_FIX]


def testParseResults_whenRuleHasNoFixAndIsKnown_usesAuthoredRecommendation() -> None:
    result = list(
        utils.parse_results(
            {"results": [_finding_without_fix(_KNOWN_RULE_WITHOUT_FIX)]},
        )
    )

    assert len(result) == 1
    assert (
        result[0].entry.recommendation
        == utils.load_rule_recommendations()[_KNOWN_RULE_WITHOUT_FIX]
    )


def testParseResults_whenRuleHasFix_keepsFixAsRecommendation() -> None:
    result = list(
        utils.parse_results(
            {
                "results": [
                    _finding_without_fix(_KNOWN_RULE_WITHOUT_FIX, fix="debug=False")
                ]
            },
        )
    )

    assert len(result) == 1
    assert result[0].entry.recommendation == "debug=False"


def testParseResults_whenRuleIsUnknown_leavesRecommendationEmpty() -> None:
    result = list(
        utils.parse_results(
            {"results": [_finding_without_fix("custom.rules.not-in-the-table")]},
        )
    )

    assert len(result) == 1
    assert result[0].entry.recommendation == ""


def testLoadRuleRecommendations_tableIsWellFormed() -> None:
    table = utils.load_rule_recommendations()

    assert len(table) >= 1800
    for check_id, recommendation in table.items():
        assert len(check_id.split(".")) >= 3, check_id
        assert isinstance(recommendation, str), check_id
        assert recommendation == recommendation.strip(), check_id
        assert len(recommendation) > 0, check_id


INSECURE_FILE_PERMISSIONS_CHECK_ID = (
    "python.lang.security.audit.insecure-file-permissions.insecure-file-permissions"
)
STAT_0755_MODE = (
    "stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH"
)


def _insecure_file_permissions_vulnerability(
    mode_expression: str = STAT_0755_MODE,
    *,
    check_id: str = INSECURE_FILE_PERMISSIONS_CHECK_ID,
) -> dict[str, Any]:
    """Build a semgrep insecure-file-permissions finding for the given mode."""
    lines = f"os.chmod(\n        shim_path,\n        {mode_expression},\n    )"
    return {
        "check_id": check_id,
        "start": {"line": 237, "col": 5},
        "end": {"line": 240, "col": 6},
        "extra": {
            "message": (
                f"These permissions `{mode_expression}` are widely permissive and "
                "grant access to more people than may be necessary. A good default "
                "is `0o644` which gives read and write access to yourself and read "
                "access to everyone else."
            ),
            "lines": lines,
            "metavars": {"$BITS": {"abstract_content": mode_expression}},
            "metadata": {
                "technology": ["python"],
                "impact": "MEDIUM",
                "references": [],
            },
            "fix": "",
        },
        "path": "scanning_engine/device_service/daas/vpn.py",
    }


def testIsStandardExecutablePermissions_whenStat0755Mode_returnsTrue() -> None:
    """The 0755 stat bit expression of an executable shim is suppressed."""
    vulnerability = _insecure_file_permissions_vulnerability()

    assert (
        utils.is_standard_executable_permissions_insecure_file_permissions(
            vulnerability
        )
        is True
    )


def testIsStandardExecutablePermissions_whenNumeric0755Mode_returnsTrue() -> None:
    """The numeric 0755 spelling is the same standard executable mode."""
    vulnerability = _insecure_file_permissions_vulnerability("0o755")

    assert (
        utils.is_standard_executable_permissions_insecure_file_permissions(
            vulnerability
        )
        is True
    )


@pytest.mark.parametrize(
    "mode_expression",
    [
        (
            "stat.S_IRWXU\n"
            "    | stat.S_IRGRP\n"
            "    | stat.S_IXGRP\n"
            "    | stat.S_IROTH\n"
            "    | stat.S_IXOTH"
        ),
        (
            "\n    stat.S_IRWXU\n"
            "    | stat.S_IRGRP\n"
            "    | stat.S_IXGRP\n"
            "    | stat.S_IROTH\n"
            "    | stat.S_IXOTH\n"
        ),
    ],
)
def testIsStandardExecutablePermissions_whenMultilineStat0755Mode_returnsTrue(
    mode_expression: str,
) -> None:
    """Keyword-formatted multi-line bitwise-or expressions still resolve to 0755."""
    vulnerability = _insecure_file_permissions_vulnerability(mode_expression)

    assert (
        utils.is_standard_executable_permissions_insecure_file_permissions(
            vulnerability
        )
        is True
    )


def testIsStandardExecutablePermissions_whenLegacyStatAliases0755Mode_returnsTrue() -> (
    None
):
    """The stat.S_IREAD/S_IWRITE/S_IEXEC aliases resolve to the same 0755 mode."""
    mode_expression = (
        "stat.S_IREAD | stat.S_IWRITE | stat.S_IEXEC | "
        "stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH"
    )
    vulnerability = _insecure_file_permissions_vulnerability(mode_expression)

    assert (
        utils.is_standard_executable_permissions_insecure_file_permissions(
            vulnerability
        )
        is True
    )


def testIsStandardExecutablePermissions_whenDeeplyNestedMode_returnsFalse() -> None:
    """Untrusted deeply nested or long expressions decline suppression safely."""
    expressions = (
        "(" * 2000 + "0o755" + ")" * 2000,
        " | ".join(["stat.S_IRWXU"] * 2000),
    )
    for mode_expression in expressions:
        vulnerability = _insecure_file_permissions_vulnerability(mode_expression)
        assert (
            utils.is_standard_executable_permissions_insecure_file_permissions(
                vulnerability
            )
            is False
        )


@pytest.mark.parametrize(
    "mode_expression",
    [
        "0o777",
        "0o775",
        "0o757",
        "0o4755",
        "0o750",
        "0o644",
        "stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH | stat.S_IWGRP",
        "stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH | stat.S_IWOTH",
        "stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH | stat.S_ISUID",
        "stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH | stat.S_ISGID",
        "stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH | stat.S_ISVTX",
        "current_mode",
        "0o755 | current_mode",
        "0o755 + 1",
    ],
)
def testIsStandardExecutablePermissions_whenMorePermissiveOrDynamic_returnsFalse(
    mode_expression: str,
) -> None:
    """More permissive, special-bit and dynamic modes stay reportable."""
    vulnerability = _insecure_file_permissions_vulnerability(mode_expression)

    assert (
        utils.is_standard_executable_permissions_insecure_file_permissions(
            vulnerability
        )
        is False
    )


def testIsStandardExecutablePermissions_whenOtherRule_returnsFalse() -> None:
    """Only the insecure-file-permissions rule is suppressed."""
    vulnerability = _insecure_file_permissions_vulnerability(
        check_id="python.lang.security.audit.some-other-rule.some-other-rule"
    )

    assert (
        utils.is_standard_executable_permissions_insecure_file_permissions(
            vulnerability
        )
        is False
    )


def testIsStandardExecutablePermissions_whenMetavarsMissing_returnsFalse() -> None:
    """A finding without the permission expression is never suppressed."""
    vulnerability = _insecure_file_permissions_vulnerability()
    del vulnerability["extra"]["metavars"]

    assert (
        utils.is_standard_executable_permissions_insecure_file_permissions(
            vulnerability
        )
        is False
    )


def testIsStandardExecutablePermissions_whenModeInvalid_returnsFalse() -> None:
    """An unparseable permission expression is never suppressed."""
    vulnerability = _insecure_file_permissions_vulnerability("0o755 +")

    assert (
        utils.is_standard_executable_permissions_insecure_file_permissions(
            vulnerability
        )
        is False
    )


def testParseResults_whenStandard0755Executable_suppressesFinding() -> None:
    """The ticket's 0755 executable shim finding is suppressed end to end."""
    json_output = {"results": [_insecure_file_permissions_vulnerability()]}

    assert list(utils.parse_results(json_output)) == []


_INCOMPLETE_SANITIZATION_CHECK_ID = (
    "javascript.lang.security.audit.incomplete-sanitization.incomplete-sanitization"
)
PERCENT_FORMATTING_FP_LINES = (
    'typeof w == "string" && w.indexOf("%") >= 0 ? '
    'w = parseFloat(w.replace("%", "")) / 100 * g : '
    'typeof w == "string" && (w = parseFloat(w)), '
    "e.virtualSize = -w - h - v, d.forEach(E => {"
)


def _incomplete_sanitization_vulnerability(
    replace_char: str | None = '"%"',
    *,
    lines: str = PERCENT_FORMATTING_FP_LINES,
    check_id: str = _INCOMPLETE_SANITIZATION_CHECK_ID,
) -> dict[str, Any]:
    """Build an incomplete-sanitization finding with the `$CHAR` metavariable."""
    metavars: dict[str, dict[str, str]] = {}
    if replace_char is not None:
        metavars["$CHAR"] = {"abstract_content": replace_char}
    return {
        "check_id": check_id,
        "start": {"line": 1, "col": 1},
        "end": {"line": 1, "col": len(lines.encode("utf-8")) + 1},
        "path": "assets/public/assets/Dossier---cvZWRF.js",
        "extra": {
            "lines": lines,
            "message": "`$STR.replace` method will only replace the first occurrence "
            'when used with a string argument ("%").',
            "metavars": metavars,
            "metadata": {"technology": ["javascript"], "impact": "LOW"},
            "severity": "WARNING",
        },
    }


def testIsPercentFormattingIncompleteSanitization_whenPercentBeforeParseFloat_returnsTrue() -> (
    None
):
    """Stripping a percent sign before parseFloat is numeric formatting, not escaping."""
    vulnerability = _incomplete_sanitization_vulnerability()

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is True


def testIsPercentFormattingIncompleteSanitization_whenMetavarMissing_returnsTrue() -> (
    None
):
    """The exact percent-strip idiom is recovered from the lines when $CHAR is absent."""
    vulnerability = _incomplete_sanitization_vulnerability(replace_char=None)

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is True


def testIsPercentFormattingIncompleteSanitization_whenEscapingReplacement_returnsFalse() -> (
    None
):
    """Replacing `%` with an escaped value is escaping and stays reportable."""
    lines = 'w = parseFloat(w.replace("%", "&#37;")) / 100'
    vulnerability = _incomplete_sanitization_vulnerability(lines=lines)

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is False


def testIsPercentFormattingIncompleteSanitization_whenNonPercentMetavar_returnsFalse() -> (
    None
):
    """A different metacharacter stays reportable even if the lines also strip `%`."""
    lines = 'parseFloat(w.replace("%", "")); x.replace("<", "")'
    vulnerability = _incomplete_sanitization_vulnerability('"<"', lines=lines)

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is False


def testIsPercentFormattingIncompleteSanitization_whenNoNumericContext_returnsFalse() -> (
    None
):
    """A percent-strip outside numeric parsing is not suppressed."""
    lines = 'output = value.replace("%", "")'
    vulnerability = _incomplete_sanitization_vulnerability(lines=lines)

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is False


def testIsPercentFormattingIncompleteSanitization_whenOtherRule_returnsFalse() -> None:
    """Only the incomplete-sanitization rule is suppressed."""
    vulnerability = _incomplete_sanitization_vulnerability(
        check_id="javascript.lang.security.audit.some-other-rule"
    )

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is False


def testIsPercentFormattingIncompleteSanitization_whenNoExtra_returnsFalse() -> None:
    """A finding without extra lines is never suppressed."""
    vulnerability = {"check_id": _INCOMPLETE_SANITIZATION_CHECK_ID}

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is False


@pytest.mark.parametrize(
    "context",
    [
        "//100",
        "/100/",
        "url = '/assets/100';",
        "url = 'https://example.com/100';",
        "result = w / 100.5;",
    ],
)
def testIsPercentFormattingIncompleteSanitization_whenIncidentalDivisionLikeText_returnsFalse(
    context: str,
) -> None:
    """Comments, URLs, regex literals and decimals do not form a division context."""
    lines = f'w = value.replace("%", ""); {context}'
    vulnerability = _incomplete_sanitization_vulnerability(lines=lines)

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is False


def testIsPercentFormattingIncompleteSanitization_whenDivisionBy100_returnsTrue() -> (
    None
):
    """A real operand divided by 100 is a numeric parse context."""
    lines = 'w = value.replace("%", "") / 100'
    vulnerability = _incomplete_sanitization_vulnerability(lines=lines)

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is True


def testIsPercentFormattingIncompleteSanitization_whenMatchHasNoEnd_returnsFalse() -> (
    None
):
    """Missing match bounds cannot establish that the percent strip belongs to the finding."""
    vulnerability = _incomplete_sanitization_vulnerability()
    vulnerability.pop("end")

    assert utils.is_percent_formatting_incomplete_sanitization(vulnerability) is False


@pytest.mark.parametrize(
    "prefix",
    [
        'parseFloat(a.replace("%", "")) / 100;',
        '/* parseFloat(a.replace("%", "")) / 100 */',
    ],
)
def testParseResults_whenEscapingReplaceOutsideBenignStripMatch_keepsFinding(
    prefix: str,
) -> None:
    """An unrelated percent strip on a minified line cannot mute an escaping replacement."""
    matched = 'b.replace("%", "&#37;")'
    lines = prefix + matched + ";"
    vulnerability = _incomplete_sanitization_vulnerability(lines=lines)
    column = len(prefix.encode("utf-8")) + 1
    vulnerability["start"] = {"line": 1, "col": column}
    vulnerability["end"] = {"line": 1, "col": column + len(matched)}

    result = list(utils.parse_results({"path": "app.js", "results": [vulnerability]}))

    assert len(result) == 1
    assert result[0].entry.title == "Incomplete Sanitization"


def testParseResults_whenEscapingReplaceMatchIsNonPercent_keepsFinding() -> None:
    """The matched span must itself be the empty `%` strip, not another replacement."""
    lines = 'parseFloat(a.replace("%", "")) / 100; b.replace("x", "");'
    matched = 'b.replace("x", "")'
    vulnerability = _incomplete_sanitization_vulnerability('"x"', lines=lines)
    column = lines.index(matched) + 1
    vulnerability["start"] = {"line": 1, "col": column}
    vulnerability["end"] = {"line": 1, "col": column + len(matched)}

    result = list(utils.parse_results({"path": "app.js", "results": [vulnerability]}))

    assert len(result) == 1


def testParseResults_whenPercentFormattingIncompleteSanitization_suppressesFinding() -> (
    None
):
    """The exact percent-formatting false positive is not reported."""
    json_output = {
        "path": "assets/public/assets/Dossier---cvZWRF.js",
        "results": [_incomplete_sanitization_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenWorldWritablePermissions_keepsFinding() -> None:
    """A more permissive mode still yields the insecure-file-permissions finding."""
    json_output = {"results": [_insecure_file_permissions_vulnerability("0o777")]}

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Insecure File Permissions"


def testParseResults_whenOtherRuleWith0755Mode_keepsFinding() -> None:
    """The mode filter never suppresses a different check id."""
    vulnerability = _insecure_file_permissions_vulnerability(
        check_id="python.lang.security.audit.some-other-rule.some-other-rule"
    )

    result = list(utils.parse_results({"results": [vulnerability]}))

    assert len(result) == 1


def testParseResults_whenEscapingPercentReplace_keepsFinding() -> None:
    """An escaping percent replacement still yields the Incomplete Sanitization finding."""
    json_output = {
        "path": "app.js",
        "results": [
            _incomplete_sanitization_vulnerability(
                lines='w = parseFloat(w.replace("%", "&#37;")) / 100'
            )
        ],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Incomplete Sanitization"


_NON_LITERAL_REGEXP_CHECK_ID = (
    "javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp"
)
NON_LITERAL_REGEXP_FP_LINES = (
    "    citationPattern = new RegExp(\n"
    "                `(^|[^A-Za-z0-9_])(id${escapedId})(?=$|[^A-Za-z0-9_])`,\n"
    "                'g'\n"
    "            );"
)


def _non_literal_regexp_vulnerability(
    lines: str = NON_LITERAL_REGEXP_FP_LINES,
    *,
    tainted_arg: str | None = "docs",
    check_id: str = _NON_LITERAL_REGEXP_CHECK_ID,
) -> dict[str, Any]:
    """Build a semgrep detect-non-literal-regexp finding for the given sink."""
    split_lines = lines.splitlines()
    first_line = split_lines[0] if split_lines else ""
    caller = "new RegExp(" if "new RegExp(" in first_line else "RegExp("
    start_col = first_line.find(caller) + 1 if caller in first_line else 1
    if len(split_lines) == 1:
        end_col = len(first_line.encode("utf-8")) + 1
    else:
        end_col = len(split_lines[-1].encode("utf-8"))
    metavars: dict[str, dict[str, str]] = {}
    if tainted_arg is not None:
        metavars["$ARG"] = {"abstract_content": tainted_arg}
    return {
        "check_id": check_id,
        "start": {"line": 1, "col": start_col},
        "end": {"line": len(split_lines), "col": end_col},
        "path": "assets/public/app/js/components/ai/utils.js",
        "extra": {
            "message": (
                "RegExp() called with a `docs` function argument, this might "
                "allow an attacker to cause a Regular Expression Denial-of-Service."
            ),
            "lines": lines,
            "metavars": metavars,
            "metadata": {"technology": ["javascript"], "impact": "MEDIUM"},
            "severity": "WARNING",
        },
    }


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenTicketPattern_returnsTrue() -> (
    None
):
    """The ticket's escaped-identifier template pattern is quantifier-free."""
    vulnerability = _non_literal_regexp_vulnerability()

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is True
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenSanitizedIdentifier_returnsTrue() -> (
    None
):
    """Another explicitly escaped/sanitized identifier interpolation is suppressed."""
    lines = "citationPattern = new RegExp(`(^|x)(id${sanitizedId})(?=x|y)`, 'g');"
    vulnerability = _non_literal_regexp_vulnerability(lines)

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is True
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenConcatenatedParameter_returnsFalse() -> (
    None
):
    """The rule's concatenated raw parameter case is a real candidate and stays."""
    lines = 'const reg = new RegExp("\\\\w+" + name);'
    vulnerability = _non_literal_regexp_vulnerability(lines, tainted_arg="name")

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenUnescapedIdentifier_returnsFalse() -> (
    None
):
    """An identifier not named as escaped stays reportable."""
    lines = "citationPattern = new RegExp(`(^|x)(id${name})(?=x|y)`, 'g');"
    vulnerability = _non_literal_regexp_vulnerability(lines)

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenTaintedParameterDirectlyInterpolated_returnsFalse() -> (
    None
):
    """An escaped-looking function parameter used directly was never transformed."""
    lines = "citationPattern = new RegExp(`(^|x)(id${escapedId})(?=x|y)`, 'g');"
    vulnerability = _non_literal_regexp_vulnerability(lines, tainted_arg="escapedId")

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


@pytest.mark.parametrize(
    "pattern",
    [
        "`(id${escapedId})+$`",
        "`(id${escapedId})*$`",
        "`(id${escapedId})?$`",
        "`(id${escapedId}){2,}$`",
        "`(a+)+${escapedId}$`",
        "`(a\\+)\\+${escapedId}$`",
        "`(a\\x2b)${escapedId}$`",
        "`(a\\u002b)${escapedId}$`",
    ],
)
def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenQuantifier_returnsFalse(
    pattern: str,
) -> None:
    """Any static quantifier can make the built regex backtrack and stays reported."""
    lines = f"citationPattern = new RegExp({pattern}, 'g');"
    vulnerability = _non_literal_regexp_vulnerability(lines)

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenBackslashEscapedPlus_returnsTrue() -> (
    None
):
    """An escaped backslash keeps a JS regex `+` escaped and linear."""
    lines = "citationPattern = new RegExp(`(a\\\\+)(id${escapedId})$`, 'g');"
    vulnerability = _non_literal_regexp_vulnerability(lines)

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is True
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenComplexInterpolation_returnsFalse() -> (
    None
):
    """A computed interpolation is not a known escaped identifier."""
    lines = "citationPattern = new RegExp(`(id${escapeRegExp(docs)})`, 'g');"
    vulnerability = _non_literal_regexp_vulnerability(lines)

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenMetavarMissing_returnsFalse() -> (
    None
):
    """Without the tainted argument metavar, direct interpolation cannot be ruled out."""
    vulnerability = _non_literal_regexp_vulnerability(tainted_arg=None)

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenOtherRule_returnsFalse() -> (
    None
):
    """Only the detect-non-literal-regexp rule is suppressed."""
    vulnerability = _non_literal_regexp_vulnerability(
        check_id="javascript.lang.security.audit.some-other-rule.some-other-rule"
    )

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenNoExtra_returnsFalse() -> (
    None
):
    """A finding without extra lines is never suppressed."""
    vulnerability = {"check_id": _NON_LITERAL_REGEXP_CHECK_ID}

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


def testIsEscapedTemplateLiteralDetectNonLiteralRegexp_whenMatchHasNoEnd_returnsFalse() -> (
    None
):
    """Missing match bounds cannot establish which call is the finding."""
    vulnerability = _non_literal_regexp_vulnerability()
    vulnerability.pop("end")

    assert (
        utils.is_escaped_template_literal_detect_non_literal_regexp(vulnerability)
        is False
    )


def testParseResults_whenEscapedTemplateRegexp_suppressesFinding() -> None:
    """The ticket's false positive is not reported end to end."""
    json_output = {
        "path": "assets/public/app/js/components/ai/utils.js",
        "results": [_non_literal_regexp_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenGenuineNonLiteralRegexp_keepsFinding() -> None:
    """A concatenated raw parameter still yields the finding."""
    lines = 'const reg = new RegExp("\\\\w+" + name);'
    json_output = {
        "path": "app.js",
        "results": [_non_literal_regexp_vulnerability(lines, tainted_arg="name")],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Detect Non Literal Regexp"


def testParseResults_whenQuantifierTemplateRegexp_keepsFinding() -> None:
    """A template pattern carrying a quantifier still yields the finding."""
    lines = "citationPattern = new RegExp(`(id${escapedId})+$`, 'g');"
    json_output = {
        "path": "app.js",
        "results": [_non_literal_regexp_vulnerability(lines)],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Detect Non Literal Regexp"


def testParseResults_whenMinifiedLineHasUnrelatedSafeTemplateRegexp_keepsFinding() -> (
    None
):
    """The exact sink span must be the safe template call, not another call on the line."""
    lines = (
        "const ok = new RegExp(`(id${escapedId})`, 'g'); "
        'const bad = new RegExp("\\\\w+" + name);'
    )
    vulnerability = _non_literal_regexp_vulnerability(lines, tainted_arg="name")
    bad_start = lines.index('new RegExp("')
    bad_end = lines.index(";", bad_start)
    vulnerability["start"] = {"line": 1, "col": bad_start + 1}
    vulnerability["end"] = {"line": 1, "col": bad_end + 1}

    result = list(utils.parse_results({"path": "app.js", "results": [vulnerability]}))

    assert len(result) == 1
    assert result[0].entry.title == "Detect Non Literal Regexp"


_INSECURE_WEBSOCKET_CHECK_ID = (
    "javascript.lang.security.detect-insecure-websocket.detect-insecure-websocket"
)
INSECURE_WEBSOCKET_PROSE_LINE = '        " no se usan conexiones ws:// sin cifrar."'


def _insecure_websocket_vulnerability(
    lines: str,
    *,
    check_id: str = _INSECURE_WEBSOCKET_CHECK_ID,
) -> dict[str, Any]:
    """Build a detect-insecure-websocket finding with exact match bounds."""
    start_index = lines.rfind("ws://")
    start_col = len(lines[:start_index].encode("utf-8")) + 1
    end_col = start_col + len(b"ws://")
    return {
        "check_id": check_id,
        "start": {"line": 1, "col": start_col},
        "end": {"line": 1, "col": end_col},
        "path": (
            "reporting_engine/reporting_engine/scan_categories/categories/es/"
            "owasp_asvs_5_0.py"
        ),
        "extra": {
            "lines": lines,
            "message": "Insecure WebSocket Detected. WebSocket Secure (wss) "
            "should be used for all WebSocket connections.",
            "metadata": {"technology": ["regex"], "impact": "MEDIUM"},
            "severity": "ERROR",
        },
    }


def testIsProseMentionInsecureWebsocket_whenSentenceMentionsScheme_returnsTrue() -> (
    None
):
    """A ws:// token bounded by spaces is documentation prose, not an endpoint."""
    vulnerability = _insecure_websocket_vulnerability(INSECURE_WEBSOCKET_PROSE_LINE)

    assert utils.is_prose_mention_insecure_websocket(vulnerability) is True


def testIsProseMentionInsecureWebsocket_whenOtherRule_returnsFalse() -> None:
    """Only the detect-insecure-websocket rule is suppressed."""
    vulnerability = _insecure_websocket_vulnerability(
        INSECURE_WEBSOCKET_PROSE_LINE,
        check_id="javascript.lang.security.some-other-rule",
    )

    assert utils.is_prose_mention_insecure_websocket(vulnerability) is False


def testIsProseMentionInsecureWebsocket_whenNoExtra_returnsFalse() -> None:
    """A finding without extra lines is never suppressed."""
    vulnerability = {"check_id": _INSECURE_WEBSOCKET_CHECK_ID}

    assert utils.is_prose_mention_insecure_websocket(vulnerability) is False


def testIsProseMentionInsecureWebsocket_whenMatchHasNoEnd_returnsFalse() -> None:
    """Missing match bounds cannot establish that the mention is whitespace-bounded."""
    vulnerability = _insecure_websocket_vulnerability(INSECURE_WEBSOCKET_PROSE_LINE)
    vulnerability.pop("end")

    assert utils.is_prose_mention_insecure_websocket(vulnerability) is False


def testIsProseMentionInsecureWebsocket_whenStartIsNone_returnsFalse() -> None:
    """A non-dict start bound keeps the finding without raising."""
    vulnerability = _insecure_websocket_vulnerability(INSECURE_WEBSOCKET_PROSE_LINE)
    vulnerability["start"] = None

    assert utils.is_prose_mention_insecure_websocket(vulnerability) is False


@pytest.mark.parametrize(
    "lines",
    [
        'var scheme = "ws://";',
        'uri = "ws://example.com/socket"',
        'url = "ws://" + host',
        'const socket = new WebSocket("ws://example.com")',
        "ws://example.com/path",
    ],
)
def testIsProseMentionInsecureWebsocket_whenRealEndpoint_returnsFalse(
    lines: str,
) -> None:
    """Real endpoint literals and concatenations stay reportable."""
    vulnerability = _insecure_websocket_vulnerability(lines)

    assert utils.is_prose_mention_insecure_websocket(vulnerability) is False


@pytest.mark.parametrize(
    "lines",
    [
        'var scheme = "ws://";',
        'uri = "ws://example.com/socket"',
        'url = "ws://" + host',
    ],
)
def testParseResults_whenRealInsecureWebsocket_keepsFinding(lines: str) -> None:
    """Real ws:// usage still yields the Detect Insecure Websocket finding."""
    result = list(
        utils.parse_results({"results": [_insecure_websocket_vulnerability(lines)]})
    )

    assert len(result) == 1
    assert result[0].entry.title == "Detect Insecure Websocket"


def testParseResults_whenProseMentionsInsecureWebsocket_suppressesFinding() -> None:
    """The ticket's documentation-prose false positive is not reported."""
    json_output = {
        "path": (
            "reporting_engine/reporting_engine/scan_categories/categories/es/"
            "owasp_asvs_5_0.py"
        ),
        "results": [_insecure_websocket_vulnerability(INSECURE_WEBSOCKET_PROSE_LINE)],
    }

    assert list(utils.parse_results(json_output)) == []


PICKLE_CHECK_ID = "python.lang.security.deserialization.pickle.avoid-pickle"
PICKLE_DUMP_FP_LINES = (
    "pickle.dump(\n"
    "                {\n"
    '                    "text_metadata": self.text_metadata,\n'
    "                },\n"
    "                f,\n"
    "            )"
)


def _pickle_vulnerability(
    function_name: str | None = "dump",
    *,
    lines: str | None = None,
    check_id: str = PICKLE_CHECK_ID,
) -> dict[str, Any]:
    """Build an avoid-pickle finding with the `$FUNC` metavariable."""
    if lines is None:
        lines = (
            f"pickle.{function_name}(data, f)"
            if function_name is not None
            else "pickle(data, f)"
        )
    metavars: dict[str, dict[str, str]] = {}
    if function_name is not None:
        metavars["$FUNC"] = {"abstract_content": function_name}
    return {
        "check_id": check_id,
        "start": {"line": 147, "col": 13},
        "end": {"line": 153, "col": 14},
        "path": "reporting_engine/copilot/agent/docs/indexer.py",
        "extra": {
            "lines": lines,
            "message": (
                "Avoid using `pickle`, which is known to lead to code execution "
                "vulnerabilities. When unpickling, the serialized data could be "
                "manipulated to run arbitrary code. Instead, consider serializing "
                "the relevant data as JSON or a similar text-based serialization "
                "format."
            ),
            "metavars": metavars,
            "metadata": {
                "technology": ["python"],
                "impact": "MEDIUM",
                "references": [],
            },
            "severity": "WARNING",
        },
    }


def testIsPickleSerializationAvoidPickle_whenPickleDump_returnsTrue() -> None:
    """Serializing local index metadata with pickle.dump is not deserialization."""
    vulnerability = _pickle_vulnerability(lines=PICKLE_DUMP_FP_LINES)

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is True


def testIsPickleSerializationAvoidPickle_whenPickleDumps_returnsTrue() -> None:
    """Serializing to bytes with pickle.dumps has the same serialization-only risk."""
    vulnerability = _pickle_vulnerability("dumps")

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is True


def testIsPickleSerializationAvoidPickle_whenAliasedDump_returnsTrue() -> None:
    """An aliased pickle import still binds the serialization function name."""
    vulnerability = _pickle_vulnerability("dump", lines="p.dump(data, f)")

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is True


@pytest.mark.parametrize(
    "function_name", ["load", "loads", "Unpickler", "Pickler", "open"]
)
def testIsPickleSerializationAvoidPickle_whenNotSerialization_returnsFalse(
    function_name: str,
) -> None:
    """Deserialization and every other pickle function stay reportable."""
    vulnerability = _pickle_vulnerability(function_name)

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is False


def testIsPickleSerializationAvoidPickle_whenOtherRule_returnsFalse() -> None:
    """Only the avoid-pickle rule is suppressed."""
    vulnerability = _pickle_vulnerability(
        check_id="python.lang.security.deserialization.some-other-rule"
    )

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is False


def testIsPickleSerializationAvoidPickle_whenMetavarMissing_returnsFalse() -> None:
    """A finding without the matched function name is never suppressed."""
    vulnerability = _pickle_vulnerability(function_name=None)

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is False


def testIsPickleSerializationAvoidPickle_whenExtraMissing_returnsFalse() -> None:
    """A finding without extra data is never suppressed."""
    vulnerability = {"check_id": PICKLE_CHECK_ID}

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is False


def testIsPickleSerializationAvoidPickle_whenMetavarsMissing_returnsFalse() -> None:
    """A finding without metavariables is never suppressed."""
    vulnerability = _pickle_vulnerability()
    del vulnerability["extra"]["metavars"]

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is False


def testIsPickleSerializationAvoidPickle_whenMetavarNotString_returnsFalse() -> None:
    """A malformed function metavariable is never suppressed."""
    vulnerability = _pickle_vulnerability()
    vulnerability["extra"]["metavars"]["$FUNC"] = {"abstract_content": 1}

    assert utils.is_pickle_serialization_avoid_pickle(vulnerability) is False


def testParseResults_whenPickleDump_suppressesFinding() -> None:
    """The ticket's pickle.dump serialization finding is suppressed end to end."""
    json_output = {
        "path": "reporting_engine/copilot/agent/docs/indexer.py",
        "results": [_pickle_vulnerability(lines=PICKLE_DUMP_FP_LINES)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenPickleLoad_keepsFinding() -> None:
    """A pickle.load deserialization finding still yields the Avoid Pickle finding."""
    json_output = {
        "path": "reporting_engine/copilot/agent/docs/indexer.py",
        "results": [_pickle_vulnerability("load", lines="pickle.load(f)")],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Avoid Pickle"


def testParseResults_whenOtherRuleUsesPickleDump_keepsFinding() -> None:
    """The filter never suppresses a different check id."""
    vulnerability = _pickle_vulnerability(
        check_id="python.lang.security.deserialization.some-other-rule"
    )

    result = list(utils.parse_results({"results": [vulnerability]}))

    assert len(result) == 1
    assert result[0].entry.title == "Some Other Rule"


_TEMPLATE_TRANSLATE_AS_NO_ESCAPE_CHECK_ID = (
    "python.django.security.audit.xss."
    "template-translate-as-no-escape.template-translate-as-no-escape"
)
TEMPLATE_TRANSLATE_FP_LINES = (
    '                            <th>{% trans "Targets" %}</th>\n'
    "                            <td>{% list_separator as sep %}"
    "{{ scan.target.network_ptr.networks|join:sep }}</td>"
)


def _template_translate_as_no_escape_vulnerability(
    lines: str = TEMPLATE_TRANSLATE_FP_LINES,
    *,
    trans_variable: str | None = "sep",
    check_id: str = _TEMPLATE_TRANSLATE_AS_NO_ESCAPE_CHECK_ID,
) -> dict[str, Any]:
    """Build a template-translate-as-no-escape finding with the `$TRANS` metavariable."""
    metavars: dict[str, dict[str, str]] = {}
    if trans_variable is not None:
        metavars["$TRANS"] = {"abstract_content": trans_variable}
    return {
        "check_id": check_id,
        "start": {"line": 73, "col": 33},
        "end": {"line": 74, "col": 107},
        "path": (
            "reporting_engine/user_portal/templates/user_portal/"
            "application_info_card.html"
        ),
        "extra": {
            "lines": lines,
            "message": (
                "Translated strings will not be escaped when rendered in a "
                "template. This leads to a vulnerability where translators could "
                "include malicious script tags in their translations. Consider "
                "using `force_escape` to explicitly escape a translated text."
            ),
            "metavars": metavars,
            "metadata": {
                "technology": ["django"],
                "impact": "MEDIUM",
                "references": [],
            },
            "severity": "INFO",
        },
    }


def testIsNonTranslationVariableTemplateTranslate_whenTicketCrossTagMatch_returnsTrue() -> (
    None
):
    """The inline trans tag bound to another tag's `as sep` is suppressed."""
    vulnerability = _template_translate_as_no_escape_vulnerability()

    assert (
        utils.is_non_translation_variable_template_translate_as_no_escape(vulnerability)
        is True
    )


def testIsNonTranslationVariableTemplateTranslate_whenInlineTranslateTag_returnsTrue() -> (
    None
):
    """The same cross-tag binding with `translate` is also suppressed."""
    lines = (
        '                            <th>{% translate "Targets" %}</th>\n'
        "                            <td>{% list_separator as sep %}"
        "{{ scan.target.network_ptr.networks|join:sep }}</td>"
    )
    vulnerability = _template_translate_as_no_escape_vulnerability(lines)

    assert (
        utils.is_non_translation_variable_template_translate_as_no_escape(vulnerability)
        is True
    )


@pytest.mark.parametrize(
    ("lines", "variable"),
    [
        ('{% trans "Hello world" as title %}\n<p>{{ title }}</p>', "title"),
        (
            '{% translate "Hello world" as the_title %}\n<h1>{{ the_title }}</h1>',
            "the_title",
        ),
        (
            '{% translate "Hello world" context "greeting" as title %}\n{{ title }}',
            "title",
        ),
        ('{% trans "100% done" as title %}\n{{ title }}', "title"),
    ],
)
def testIsNonTranslationVariableTemplateTranslate_whenVariableAssignedByTranslationTag_returnsFalse(
    lines: str,
    variable: str,
) -> None:
    """Genuine `trans`/`translate ... as var` findings stay reportable."""
    vulnerability = _template_translate_as_no_escape_vulnerability(
        lines, trans_variable=variable
    )

    assert (
        utils.is_non_translation_variable_template_translate_as_no_escape(vulnerability)
        is False
    )


def testIsNonTranslationVariableTemplateTranslate_whenVariableHasWhitespace_returnsFalse() -> (
    None
):
    """Whitespace around the captured $TRANS is normalized before membership."""
    lines = '{% trans "Hello world" as title %}\n<p>{{ title }}</p>'
    vulnerability = _template_translate_as_no_escape_vulnerability(
        lines, trans_variable=" title "
    )

    assert (
        utils.is_non_translation_variable_template_translate_as_no_escape(vulnerability)
        is False
    )


def testIsNonTranslationVariableTemplateTranslate_whenAsOnlyInsideString_returnsTrue() -> (
    None
):
    """An `as` inside the translation string is not an assignment."""
    lines = (
        '{% trans "log in as sep" %}\n'
        "{% list_separator as sep %}\n"
        "{{ scan.target.network_ptr.networks|join:sep }}"
    )
    vulnerability = _template_translate_as_no_escape_vulnerability(lines)

    assert (
        utils.is_non_translation_variable_template_translate_as_no_escape(vulnerability)
        is True
    )


def testIsNonTranslationVariableTemplateTranslate_whenOtherRule_returnsFalse() -> None:
    """Other template rules are never suppressed."""
    vulnerability = _template_translate_as_no_escape_vulnerability(
        check_id="python.django.security.audit.xss.some-other-rule.some-other-rule"
    )

    assert (
        utils.is_non_translation_variable_template_translate_as_no_escape(vulnerability)
        is False
    )


def testIsNonTranslationVariableTemplateTranslate_whenMetavarsMissing_returnsFalse() -> (
    None
):
    """A finding without `$TRANS` is never suppressed."""
    vulnerability = _template_translate_as_no_escape_vulnerability(trans_variable=None)

    assert (
        utils.is_non_translation_variable_template_translate_as_no_escape(vulnerability)
        is False
    )


def testIsNonTranslationVariableTemplateTranslate_whenLinesMissing_returnsFalse() -> (
    None
):
    """A finding without matched lines is never suppressed."""
    vulnerability = _template_translate_as_no_escape_vulnerability()
    del vulnerability["extra"]["lines"]

    assert (
        utils.is_non_translation_variable_template_translate_as_no_escape(vulnerability)
        is False
    )


def testParseResults_whenTranslatedLiteralCrossTagBound_suppressesFinding() -> None:
    """The exact application_info_card.html false positive is not reported."""
    json_output = {
        "path": (
            "reporting_engine/user_portal/templates/user_portal/"
            "application_info_card.html"
        ),
        "results": [_template_translate_as_no_escape_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenTranslationVariableRenderedWithoutForceEscape_keepsFinding() -> (
    None
):
    """A genuine `trans ... as var` finding still yields the vulnerability."""
    lines = '{% trans "Hello world" as title %}\n<p>{{ title }}</p>'
    vulnerability = _template_translate_as_no_escape_vulnerability(
        lines, trans_variable="title"
    )

    result = list(utils.parse_results({"results": [vulnerability]}))

    assert len(result) == 1
    assert result[0].entry.title == "Template Translate As No Escape"


_REACT_DANGEROUSLY_SET_INNER_HTML_CHECK_ID = (
    "typescript.react.security.audit.react-dangerouslysetinnerhtml."
    "react-dangerouslysetinnerhtml"
)
REACT_DANGEROUSLY_SET_INNER_HTML_FP_LINES = (
    "        <span dangerouslySetInnerHTML={{ __html: sanitizedCellValue }} />"
)


def _react_dangerously_set_inner_html_vulnerability(
    lines: str = REACT_DANGEROUSLY_SET_INNER_HTML_FP_LINES,
    *,
    expression: str = "sanitizedCellValue",
    check_id: str = _REACT_DANGEROUSLY_SET_INNER_HTML_CHECK_ID,
) -> dict[str, Any]:
    """Build a React dangerouslySetInnerHTML finding matching ``expression``."""
    start_col = lines.index(expression) + 1
    end_col = start_col + len(expression)
    return {
        "check_id": check_id,
        "start": {"line": 1, "col": start_col},
        "end": {"line": 1, "col": end_col},
        "path": (
            "wazuh-dashboard/src/plugins/agent_traces/public/components/"
            "data_table/table_cell/non_filterable_table_cell.tsx"
        ),
        "extra": {
            "lines": lines,
            "message": (
                "Detection of dangerouslySetInnerHTML from non-constant definition. "
                "This can inadvertently expose users to cross-site scripting (XSS)."
            ),
            "metadata": {
                "technology": ["typescript", "react"],
                "impact": "MEDIUM",
                "references": [],
            },
            "severity": "WARNING",
        },
    }


def testIsSanitizedValueReactDangerouslySetInnerHtml_whenTicketSnippet_returnsTrue() -> (
    None
):
    """The table cell binding a sanitized prop is the ticket's false positive."""
    vulnerability = _react_dangerously_set_inner_html_vulnerability()

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability) is True
    )


@pytest.mark.parametrize(
    "expression",
    [
        "sanitizedCellValue",
        "sanitizedContent",
        "sanitizedHtml",
        "sanitisedValue",
    ],
)
def testIsSanitizedValueReactDangerouslySetInnerHtml_whenSanitizedIdentifier_returnsTrue(
    expression: str,
) -> None:
    """A bare identifier explicitly named as sanitized is suppressed."""
    lines = f"<span dangerouslySetInnerHTML={{{{ __html: {expression} }}}} />"
    vulnerability = _react_dangerously_set_inner_html_vulnerability(
        lines, expression=expression
    )

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability) is True
    )


def testIsSanitizedValueReactDangerouslySetInnerHtml_whenShortCheckId_returnsTrue() -> (
    None
):
    """The local opengrep output uses the bare rule id."""
    vulnerability = _react_dangerously_set_inner_html_vulnerability(
        check_id="react-dangerouslysetinnerhtml"
    )

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability) is True
    )


@pytest.mark.parametrize(
    "expression",
    [
        "cellValue",
        "value as string",
        "output",
        "setting.description || ''",
        "props.sanitizedCellValue",
        "sanitizedCellValue + rawHtml",
        "sanitizedCellValue()",
        "sanitizeCellValue(raw)",
        "sanitized",
        "_sanitizedCellValue",
    ],
)
def testIsSanitizedValueReactDangerouslySetInnerHtml_whenRawOrCompoundExpression_returnsFalse(
    expression: str,
) -> None:
    """Raw bindings, property accesses, calls and expressions stay reportable."""
    lines = f"<span dangerouslySetInnerHTML={{{{ __html: {expression} }}}} />"
    vulnerability = _react_dangerously_set_inner_html_vulnerability(
        lines, expression=expression
    )

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability)
        is False
    )


def testIsSanitizedValueReactDangerouslySetInnerHtml_whenRawBindingWithSanitizedComment_returnsFalse() -> (
    None
):
    """Only the matched __html expression counts, not another token on the line."""
    lines = "dangerouslySetInnerHTML={{ __html: rawValue /* sanitizedCellValue */ }}"
    vulnerability = _react_dangerously_set_inner_html_vulnerability(
        lines, expression="rawValue"
    )

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability)
        is False
    )


def testIsSanitizedValueReactDangerouslySetInnerHtml_whenOtherRule_returnsFalse() -> (
    None
):
    """Only the react-dangerouslysetinnerhtml rule is suppressed."""
    vulnerability = _react_dangerously_set_inner_html_vulnerability(
        check_id="typescript.react.security.audit.some-other-rule.some-other-rule"
    )

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability)
        is False
    )


def testIsSanitizedValueReactDangerouslySetInnerHtml_whenExtraMissing_returnsFalse() -> (
    None
):
    """A finding without extra lines is never suppressed."""
    vulnerability: dict[str, Any] = {
        "check_id": _REACT_DANGEROUSLY_SET_INNER_HTML_CHECK_ID
    }

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability)
        is False
    )


def testIsSanitizedValueReactDangerouslySetInnerHtml_whenLinesMissing_returnsFalse() -> (
    None
):
    """Missing lines cannot establish the matched identifier."""
    vulnerability = _react_dangerously_set_inner_html_vulnerability()
    del vulnerability["extra"]["lines"]

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability)
        is False
    )


def testIsSanitizedValueReactDangerouslySetInnerHtml_whenBoundsMissing_returnsFalse() -> (
    None
):
    """Ambiguous match bounds are retained conservatively."""
    for key in ("start", "end"):
        vulnerability = _react_dangerously_set_inner_html_vulnerability()
        vulnerability.pop(key)
        assert (
            utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability)
            is False
        )


def testIsSanitizedValueReactDangerouslySetInnerHtml_whenMultiline_returnsFalse() -> (
    None
):
    """A multi-line binding is not matched by the single-line source helper."""
    lines = "<span\n  dangerouslySetInnerHTML={{ __html: sanitizedCellValue }}\n/>"
    vulnerability = _react_dangerously_set_inner_html_vulnerability(lines)

    assert (
        utils.is_sanitized_value_react_dangerously_set_inner_html(vulnerability)
        is False
    )


def testParseResults_whenSanitizedValueReactDangerouslySetInnerHtml_suppressesFinding() -> (
    None
):
    """The exact ticket finding is not reported."""
    json_output = {"results": [_react_dangerously_set_inner_html_vulnerability()]}

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenSanitizedContentReactDangerouslySetInnerHtml_suppressesFinding() -> (
    None
):
    """The sibling sanitizedContent binding is suppressed too."""
    lines = "        dangerouslySetInnerHTML={{ __html: sanitizedContent }}"
    vulnerability = _react_dangerously_set_inner_html_vulnerability(
        lines, expression="sanitizedContent"
    )
    json_output = {"results": [vulnerability]}

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenRawReactDangerouslySetInnerHtml_keepsFinding() -> None:
    """A raw parameter binding still yields the React finding."""
    lines = "<span dangerouslySetInnerHTML={{ __html: cellValue }} />"
    vulnerability = _react_dangerously_set_inner_html_vulnerability(
        lines, expression="cellValue"
    )
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "React Dangerouslysetinnerhtml"


def testParseResults_whenOtherRuleWithSanitizedValue_keepsFinding() -> None:
    """The filter never suppresses a different check id."""
    vulnerability = _react_dangerously_set_inner_html_vulnerability(
        check_id="typescript.react.security.audit.some-other-rule.some-other-rule"
    )
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Some Other Rule"


MISSING_INTEGRITY_CHECK_ID = "html.security.audit.missing-integrity.missing-integrity"
CANONICAL_LINK_TAG = '<link rel="canonical" href="https://al-farooq.com/app">'


def _missing_integrity_vulnerability(
    tag: str = CANONICAL_LINK_TAG,
    *,
    check_id: str = MISSING_INTEGRITY_CHECK_ID,
    start_col: int = 1,
) -> dict[str, Any]:
    """Build a missing-integrity finding matching the given tag or line."""
    tag_lines = tag.splitlines()
    line_count = len(tag_lines)
    return {
        "check_id": check_id,
        "start": {"line": 8, "col": start_col},
        "end": {
            "line": 8 + line_count - 1,
            "col": len(tag_lines[-1].encode("utf-8")) + 1,
        },
        "path": "assets/public/app/index.html",
        "extra": {
            "lines": tag,
            "message": "This tag is missing an 'integrity' subresource integrity attribute.",
            "metavars": {},
            "metadata": {"technology": ["html"], "impact": "LOW", "references": []},
            "severity": "WARNING",
        },
    }


def testIsCanonicalLinkMissingIntegrity_whenCanonicalLink_returnsTrue() -> None:
    """A canonical metadata link requires no integrity hash."""
    vulnerability = _missing_integrity_vulnerability()

    assert utils.is_canonical_link_missing_integrity(vulnerability) is True


@pytest.mark.parametrize(
    "tag",
    [
        CANONICAL_LINK_TAG,
        "<link rel='canonical' href='https://al-farooq.com/app'>",
        '<link REL="CANONICAL" href="https://al-farooq.com/app">',
        '<link href="https://al-farooq.com/app" rel="canonical">',
        '<link rel=" canonical " href="https://al-farooq.com/app">',
        '<link href="https://al-farooq.com/app" rel=canonical>',
    ],
)
def testIsCanonicalLinkMissingIntegrity_whenCanonicalVariants_returnsTrue(
    tag: str,
) -> None:
    """Attribute order, quoting, case and surrounding whitespace do not matter."""
    vulnerability = _missing_integrity_vulnerability(tag)

    assert utils.is_canonical_link_missing_integrity(vulnerability) is True


def testIsCanonicalLinkMissingIntegrity_whenMultilineCanonicalLink_returnsTrue() -> (
    None
):
    """A canonical link split across lines is still the same metadata tag."""
    tag = '<link\n    rel="canonical"\n    href="https://al-farooq.com/app"\n>'
    vulnerability = _missing_integrity_vulnerability(tag)

    assert utils.is_canonical_link_missing_integrity(vulnerability) is True


@pytest.mark.parametrize(
    "tag",
    [
        '<link rel="stylesheet" href="https://cdn.example.com/app.css">',
        '<link rel="icon" href="https://cdn.example.com/favicon.ico">',
        '<link rel="dns-prefetch" href="https://cdn.example.com">',
        '<script src="https://cdn.example.com/app.js"></script>',
        '<script rel="canonical" src="https://cdn.example.com/app.js"></script>',
        '<link data-rel="canonical" href="https://cdn.example.com/app.css">',
        '<link rel="canonical stylesheet" href="https://cdn.example.com/app.css">',
        '<link rel="canonical" rel="stylesheet" href="https://cdn.example.com/app.css">',
        '<link rel="stylesheet" href="https://cdn.example.com/a.css?x=1 rel=canonical">',
    ],
)
def testIsCanonicalLinkMissingIntegrity_whenFetchedResourceOrLookalike_returnsFalse(
    tag: str,
) -> None:
    """Resource links, script tags and rel lookalikes stay reportable."""
    vulnerability = _missing_integrity_vulnerability(tag)

    assert utils.is_canonical_link_missing_integrity(vulnerability) is False


def testIsCanonicalLinkMissingIntegrity_whenOtherRule_returnsFalse() -> None:
    """Only the missing-integrity rule is suppressed."""
    vulnerability = _missing_integrity_vulnerability(
        check_id="html.security.audit.some-other-rule.some-other-rule"
    )

    assert utils.is_canonical_link_missing_integrity(vulnerability) is False


def testIsCanonicalLinkMissingIntegrity_whenBoundsMissing_returnsFalse() -> None:
    """Missing match bounds cannot establish that the tag is the canonical link."""
    vulnerability = _missing_integrity_vulnerability()
    vulnerability.pop("end")

    assert utils.is_canonical_link_missing_integrity(vulnerability) is False


def testParseResults_whenCanonicalLinkMissingIntegrity_suppressesFinding() -> None:
    """The exact canonical-link false positive is not reported."""
    json_output = {
        "path": "assets/public/app/index.html",
        "results": [_missing_integrity_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "tag",
    [
        '<link rel="stylesheet" href="https://cdn.example.com/app.css">',
        '<script src="https://cdn.example.com/app.js"></script>',
    ],
)
def testParseResults_whenFetchedResourceMissingIntegrity_keepsFinding(tag: str) -> None:
    """A stylesheet or script without integrity is still reported."""
    json_output = {
        "path": "assets/public/app/index.html",
        "results": [_missing_integrity_vulnerability(tag)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Missing Integrity"


def testParseResults_whenCanonicalLinkSharesLineWithScript_keepsScriptFinding() -> None:
    """The exact span identifies the script finding on a minified line."""
    lines = (
        '<link rel="canonical" href="https://al-farooq.com/app">'
        '<script src="https://cdn.example.com/app.js"></script>'
    )
    script_tag = '<script src="https://cdn.example.com/app.js"></script>'
    script_start = lines.index(script_tag) + 1
    vulnerability = _missing_integrity_vulnerability(lines, start_col=script_start)
    vulnerability["end"]["col"] = script_start + len(script_tag)

    result = list(
        utils.parse_results({"path": "index.html", "results": [vulnerability]})
    )

    assert len(result) == 1
    assert result[0].entry.title == "Missing Integrity"


def testParseResults_whenScriptSharesLineWithCanonicalLink_suppressesCanonicalFinding() -> (
    None
):
    """The exact span identifies the canonical finding on a minified line."""
    lines = (
        '<script src="https://cdn.example.com/app.js"></script>'
        '<link rel="canonical" href="https://al-farooq.com/app">'
    )
    canonical_tag = '<link rel="canonical" href="https://al-farooq.com/app">'
    canonical_start = lines.index(canonical_tag) + 1
    vulnerability = _missing_integrity_vulnerability(lines, start_col=canonical_start)
    vulnerability["end"]["col"] = canonical_start + len(canonical_tag)

    result = list(
        utils.parse_results({"path": "index.html", "results": [vulnerability]})
    )

    assert result == []


# Google Play Services (GMS) is bundled as third-party library code inside apps
# under `com/google/android/gms/`. Its internal classes deserialize Base64-encoded
# maps with `new ObjectInputStream(...)` for their own state; the upstream
# object-deserialization rule flags every ObjectInputStream construction without
# a provenance check. Only that rule is suppressed inside the GMS package path;
# application deserialization and every other rule stay reportable.
OBJECT_DESERIALIZATION_LINES = (
    "return (HashMap) new ObjectInputStream(new ByteArrayInputStream("
    "Base64.decode(str.getBytes(), 0))).readObject();"
)
OBJECT_DESERIALIZATION_CHECK_ID = (
    "java.lang.security.audit.object-deserialization.object-deserialization"
)


def _object_deserialization_vulnerability(
    path: str,
    *,
    check_id: str = OBJECT_DESERIALIZATION_CHECK_ID,
) -> dict[str, Any]:
    """Build a semgrep object-deserialization finding located at the given path."""
    return {
        "check_id": check_id,
        "start": {"line": 24, "col": 17},
        "end": {
            "line": 24,
            "col": 17 + len(OBJECT_DESERIALIZATION_LINES.encode("utf-8")),
        },
        "extra": {
            "message": (
                "Found object deserialization using ObjectInputStream. "
                "Deserializing entire Java objects is dangerous because malicious "
                "actors can create Java object streams with unintended consequences."
            ),
            "lines": OBJECT_DESERIALIZATION_LINES,
            "metadata": {
                "technology": ["java"],
                "impact": "HIGH",
                "references": [],
            },
            "fix": "",
        },
        "path": path,
    }


def testIsGooglePlayServicesObjectDeserialization_whenGmsPath_returnsTrue() -> None:
    """A finding in the bundled Google Play Services package is the GMS shape."""
    path = "com/google/android/gms/internal/AbstractC2138qc.java"
    vulnerability = _object_deserialization_vulnerability(path)

    assert (
        utils.is_google_play_services_object_deserialization(vulnerability, path)
        is True
    )


def testIsGooglePlayServicesObjectDeserialization_whenPrefixedGmsPath_returnsTrue() -> (
    None
):
    """A checkout-prefixed Google Play Services path is still suppressed."""
    path = "com/google/android/gms/internal/AbstractC2138qc.java"
    vulnerability = _object_deserialization_vulnerability(path)

    assert (
        utils.is_google_play_services_object_deserialization(
            vulnerability,
            "/code/iRecorder-Video-Recorder_1.0.3_APKPure-sources/"
            "com/google/android/gms/internal/AbstractC2138qc.java",
        )
        is True
    )


def testIsGooglePlayServicesObjectDeserialization_whenApplicationPath_returnsFalse() -> (
    None
):
    """Application code outside the GMS package stays reportable."""
    path = "src/com/example/Deserialize.java"
    vulnerability = _object_deserialization_vulnerability(path)

    assert (
        utils.is_google_play_services_object_deserialization(vulnerability, path)
        is False
    )


@pytest.mark.parametrize(
    "path",
    [
        "src/com/google/android/gmsfake/Deserialize.java",
        "src/com/google/android/gms_extra/Deserialize.java",
    ],
)
def testIsGooglePlayServicesObjectDeserialization_whenLookalikePath_returnsFalse(
    path: str,
) -> None:
    """A directory merely sharing a prefix with the GMS package is not suppressed."""
    vulnerability = _object_deserialization_vulnerability(path)

    assert (
        utils.is_google_play_services_object_deserialization(vulnerability, path)
        is False
    )


def testIsGooglePlayServicesObjectDeserialization_whenOtherRuleAtGmsPath_returnsFalse() -> (
    None
):
    """Only object-deserialization is suppressed inside the GMS package path."""
    path = "com/google/android/gms/internal/AbstractC2138qc.java"
    vulnerability = _object_deserialization_vulnerability(
        path,
        check_id="java.lang.security.audit.crypto.rsa-no-padding.rsa-no-padding",
    )

    assert (
        utils.is_google_play_services_object_deserialization(vulnerability, path)
        is False
    )


def testIsGooglePlayServicesObjectDeserialization_whenPathMissing_returnsFalse() -> (
    None
):
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _object_deserialization_vulnerability(
        "com/google/android/gms/internal/AbstractC2138qc.java"
    )

    assert (
        utils.is_google_play_services_object_deserialization(vulnerability, "") is False
    )


def testIsGooglePlayServicesObjectDeserialization_whenRuleMissing_returnsFalse() -> (
    None
):
    """A missing rule id is never suppressed."""
    path = "com/google/android/gms/internal/AbstractC2138qc.java"
    vulnerability = _object_deserialization_vulnerability(path)
    del vulnerability["check_id"]

    assert (
        utils.is_google_play_services_object_deserialization(vulnerability, path)
        is False
    )


def testParseResults_whenGooglePlayServicesObjectDeserialization_suppressesFinding() -> (
    None
):
    """The bundled GMS ObjectInputStream fixture is suppressed end to end."""
    path = "com/google/android/gms/internal/AbstractC2138qc.java"
    json_output = {
        "results": [_object_deserialization_vulnerability(path)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenRepositoryArchiveGmsDeserialization_suppressesFinding() -> (
    None
):
    """The repository-archive scan shape is suppressed end to end."""
    path = (
        "iRecorder-Video-Recorder_1.0.3_APKPure-sources/"
        "com/google/android/gms/internal/AbstractC2138qc.java"
    )
    json_output = {
        "results": [_object_deserialization_vulnerability(path)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenApplicationObjectDeserialization_keepsFinding() -> None:
    """Application ObjectInputStream usage still yields the finding."""
    path = "src/com/example/Deserialize.java"
    json_output = {
        "results": [_object_deserialization_vulnerability(path)],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Object Deserialization"


@pytest.mark.parametrize(
    "check_id",
    [
        "java.lang.security.audit.crypto.rsa-no-padding.rsa-no-padding",
        "java.lang.security.audit.crypto.blowfish-insufficient-key-size.blowfish-insufficient-key-size",
        "java.lang.security.audit.weak-rsa.use-of-weak-rsa-key",
        "unknown-object-deserialization-rule",
        "",
    ],
)
def testParseResults_whenGmsOtherRule_keepsFinding(check_id: str) -> None:
    """Rules other than object-deserialization in the GMS path remain reportable."""
    path = "com/google/android/gms/internal/AbstractC2138qc.java"
    vulnerability = _object_deserialization_vulnerability(path, check_id=check_id)

    result = list(utils.parse_results({"results": [vulnerability]}))

    assert len(result) == 1


# `scripts/check-i18n.mjs` is the reporting_engine_frontend CI check for i18n
# locale files and Vue translation keys. The upstream
# path-join-resolve-traversal rule treats every function parameter as
# attacker-controlled input and flags the script's internal joins even though
# they only operate on repo-defined locale names for read-only existence and
# directory checks. Only that rule inside the CI check script is suppressed.
PATH_JOIN_RESOLVE_TRAVERSAL_CHECK_ID = (
    "javascript.lang.security.audit.path-traversal."
    "path-join-resolve-traversal.path-join-resolve-traversal"
)
CI_I18N_CHECK_SCRIPT_PATH = "scripts/check-i18n.mjs"
CI_I18N_CHECK_SCRIPT_LINES = (
    "        locale => existsSync(join(ROOT, LOCALE_DIR, locale, relPath))",
    "  f => f.endsWith('.vue') === true && existsSync(join(ROOT, f)) === true",
    "      const fullPath = join(dir, entry.name)",
)


def _path_join_resolve_traversal_vulnerability(
    path: str | None,
    *,
    check_id: str = PATH_JOIN_RESOLVE_TRAVERSAL_CHECK_ID,
    lines: str = CI_I18N_CHECK_SCRIPT_LINES[0],
) -> dict[str, Any]:
    """Build a semgrep path-join-resolve-traversal finding."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 108, "col": 1},
        "end": {
            "line": 108,
            "col": 1 + len(lines.encode("utf-8")),
        },
        "extra": {
            "message": (
                "Detected possible user input going into a `path.join` or "
                "`path.resolve` function."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["javascript", "node.js"],
                "impact": "MEDIUM",
                "references": [],
            },
            "fix": "",
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


def testIsCiI18nCheckScriptPathJoinTraversal_whenCheckScriptPath_returnsTrue() -> None:
    """The CI i18n check script path is the suppressed location."""
    path = CI_I18N_CHECK_SCRIPT_PATH
    vulnerability = _path_join_resolve_traversal_vulnerability(path)

    assert (
        utils.is_ci_i18n_check_script_path_join_traversal(vulnerability, path) is True
    )


def testIsCiI18nCheckScriptPathJoinTraversal_whenPrefixedPath_returnsTrue() -> None:
    """A checkout-prefixed CI i18n check script path is still suppressed."""
    path = "scripts/check-i18n.mjs"
    vulnerability = _path_join_resolve_traversal_vulnerability(path)

    assert (
        utils.is_ci_i18n_check_script_path_join_traversal(
            vulnerability,
            "/code/reporting_engine_frontend_abc123/scripts/check-i18n.mjs",
        )
        is True
    )


TEMPLATE_EXPLICIT_UNESCAPE_CHECK_ID = "javascript.express.security.audit.xss.pug.explicit-unescape.template-explicit-unescape"
TEMPLATE_EXPLICIT_UNESCAPE_LINES = "            if (splitted.length != 2) {"


def _template_explicit_unescape_vulnerability(
    lines: str,
    *,
    matched_source: str | None = None,
    start_col: int | None = None,
    check_id: str = TEMPLATE_EXPLICIT_UNESCAPE_CHECK_ID,
) -> dict[str, Any]:
    """Build a template-explicit-unescape finding for the given matched lines."""
    source = matched_source if matched_source is not None else lines.lstrip()
    if start_col is None:
        start_col = len(lines) - len(source) + 1
    return {
        "check_id": check_id,
        "start": {"line": 79, "col": start_col},
        "end": {
            "line": 79,
            "col": start_col + len(source.encode("utf-8")),
        },
        "path": "views/promotionVideo.pug",
        "extra": {
            "message": (
                "Detected an explicit unescape in a Pug template, using either "
                "'!=' or '!{...}'. If external data can reach these locations, "
                "your application is exposed to a cross-site scripting (XSS) "
                "vulnerability. If you must do this, ensure no external data "
                "can reach this location."
            ),
            "lines": lines,
            "metavars": {
                "$1": {
                    "start": {"line": 79, "col": start_col + 20},
                    "end": {"line": 79, "col": start_col + 22},
                    "abstract_content": "!=",
                }
            },
            "metadata": {
                "technology": ["express"],
                "impact": "MEDIUM",
                "references": [],
            },
            "severity": "WARNING",
        },
    }


def testIsJavascriptInequalityTemplateExplicitUnescape_whenTicketSnippet_returnsTrue() -> (
    None
):
    """The reported JavaScript inequality operator is not a Pug unescape."""
    vulnerability = _template_explicit_unescape_vulnerability(
        TEMPLATE_EXPLICIT_UNESCAPE_LINES, start_col=13
    )

    assert (
        utils.is_javascript_inequality_template_explicit_unescape(vulnerability) is True
    )


@pytest.mark.parametrize(
    "path",
    [
        "scripts/check-l10n.mjs",
        "scripts/check-i18n-helper.mjs",
        "scripts/check-i18n.mjs.bak",
        "scripts/check-i18n.ts",
        "src/check-i18n.mjs",
        "src/scripts/check-i18n.mjs",
        "packages/web/scripts/check-i18n.mjs",
        "/code/reporting_engine_frontend_abc123/src/scripts/check-i18n.mjs",
        "src/server/i18n.mjs",
    ],
)
def testIsCiI18nCheckScriptPathJoinTraversal_whenOtherPath_returnsFalse(
    path: str,
) -> None:
    """Other scripts and application files remain reportable."""
    vulnerability = _path_join_resolve_traversal_vulnerability(path)

    assert (
        utils.is_ci_i18n_check_script_path_join_traversal(vulnerability, path) is False
    )


def testIsCiI18nCheckScriptPathJoinTraversal_whenOtherRule_returnsFalse() -> None:
    """Only path-join-resolve-traversal is suppressed inside the check script."""
    path = CI_I18N_CHECK_SCRIPT_PATH
    vulnerability = _path_join_resolve_traversal_vulnerability(
        path,
        check_id="javascript.lang.security.audit.detect-eval-with-expression.eval",
    )

    assert (
        utils.is_ci_i18n_check_script_path_join_traversal(vulnerability, path) is False
    )


def testIsCiI18nCheckScriptPathJoinTraversal_whenPathMissing_returnsFalse() -> None:
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _path_join_resolve_traversal_vulnerability(None)

    assert utils.is_ci_i18n_check_script_path_join_traversal(vulnerability, "") is False


def testIsCiI18nCheckScriptPathJoinTraversal_whenRuleMissing_returnsFalse() -> None:
    """A missing rule id is never suppressed."""
    path = CI_I18N_CHECK_SCRIPT_PATH
    vulnerability = _path_join_resolve_traversal_vulnerability(path)
    del vulnerability["check_id"]

    assert (
        utils.is_ci_i18n_check_script_path_join_traversal(vulnerability, path) is False
    )


@pytest.mark.parametrize("lines", CI_I18N_CHECK_SCRIPT_LINES)
def testParseResults_whenCiI18nCheckScriptPathJoin_suppressesFinding(
    lines: str,
) -> None:
    """All path-join findings in the CI i18n check script are suppressed."""
    path = CI_I18N_CHECK_SCRIPT_PATH
    json_output = {
        "results": [_path_join_resolve_traversal_vulnerability(path, lines=lines)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenCiI18nCheckScriptFileScan_suppressesFinding() -> None:
    """A file scan carries the path on the top-level json output."""
    json_output = {
        "path": CI_I18N_CHECK_SCRIPT_PATH,
        "results": [_path_join_resolve_traversal_vulnerability(None)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenApplicationPathJoin_keepsFinding() -> None:
    """The same rule in application code stays reported."""
    path = "src/server/i18n.mjs"
    json_output = {
        "results": [_path_join_resolve_traversal_vulnerability(path)],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Path Join Resolve Traversal"


def testParseResults_whenOtherRuleInCiI18nCheckScript_keepsFinding() -> None:
    """Another rule in the CI i18n check script stays reported."""
    path = CI_I18N_CHECK_SCRIPT_PATH
    vulnerability = _path_join_resolve_traversal_vulnerability(
        path,
        check_id="javascript.lang.security.audit.detect-eval-with-expression.eval",
    )
    json_output = {"results": [vulnerability]}

    result = list(utils.parse_results(json_output))

    assert len(result) == 1


@pytest.mark.parametrize(
    "lines",
    [
        TEMPLATE_EXPLICIT_UNESCAPE_LINES,
        "      if (a != b) {",
        "  while (index != length) {",
        "  return a != b;",
        "  x = a != b;",
        "  if (options.timeout != 0) {",
        "  if (flags.indexOf('x') != -1) {",
        "  a(href=(foo != bar))",
    ],
)
def testIsJavascriptInequalityTemplateExplicitUnescape_whenJavascriptComparison_returnsTrue(
    lines: str,
) -> None:
    """JavaScript comparisons in scripts, conditionals or code stay suppressed."""
    vulnerability = _template_explicit_unescape_vulnerability(lines)

    assert (
        utils.is_javascript_inequality_template_explicit_unescape(vulnerability) is True
    )


@pytest.mark.parametrize(
    "lines",
    [
        "p!= variable",
        "p.foo!= variable",
        'div(class="x")!= html',
        "a(href!= url)",
        "a(href != url)",
        'a(href="x", title != y)',
        'a(href="x")!= html',
        'a(title="x != y", href != z)',
        "a&attributes(attrs)!= html",
        "a: b(href != url)",
        "input(disabled != true)",
        "p #[a(href != url)]",
    ],
)
def testIsJavascriptInequalityTemplateExplicitUnescape_whenPugUnescape_returnsFalse(
    lines: str,
) -> None:
    """Real Pug tag and attribute unescape operators remain reportable."""
    vulnerability = _template_explicit_unescape_vulnerability(lines)

    assert (
        utils.is_javascript_inequality_template_explicit_unescape(vulnerability)
        is False
    )


@pytest.mark.parametrize(
    "lines,matched_source",
    [
        ("p !{interpolated}", "!{interpolated}"),
        ("p !{a != b}", "!{a != b}"),
    ],
)
def testIsJavascriptInequalityTemplateExplicitUnescape_whenInterpolation_returnsFalse(
    lines: str, matched_source: str
) -> None:
    """The `!{...}` interpolation pattern is not a JavaScript inequality."""
    vulnerability = _template_explicit_unescape_vulnerability(
        lines, matched_source=matched_source, start_col=3
    )

    assert (
        utils.is_javascript_inequality_template_explicit_unescape(vulnerability)
        is False
    )


def testIsJavascriptInequalityTemplateExplicitUnescape_whenOtherRule_returnsFalse() -> (
    None
):
    """Only the template-explicit-unescape rule is suppressed."""
    vulnerability = _template_explicit_unescape_vulnerability(
        TEMPLATE_EXPLICIT_UNESCAPE_LINES,
        start_col=13,
        check_id="javascript.express.security.audit.xss.pug.var-in-href.var-in-href",
    )

    assert (
        utils.is_javascript_inequality_template_explicit_unescape(vulnerability)
        is False
    )


def testIsJavascriptInequalityTemplateExplicitUnescape_whenBoundsMissing_returnsFalse() -> (
    None
):
    """Missing match bounds cannot establish the operator shape."""
    vulnerability = _template_explicit_unescape_vulnerability(
        TEMPLATE_EXPLICIT_UNESCAPE_LINES, start_col=13
    )
    vulnerability.pop("end")

    assert (
        utils.is_javascript_inequality_template_explicit_unescape(vulnerability)
        is False
    )


def testParseResults_whenJavascriptInequalityTemplateExplicitUnescape_suppressesFinding() -> (
    None
):
    """The exact Pug JavaScript inequality finding is not reported."""
    json_output = {
        "path": "views/promotionVideo.pug",
        "results": [
            _template_explicit_unescape_vulnerability(
                TEMPLATE_EXPLICIT_UNESCAPE_LINES, start_col=13
            )
        ],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "lines,matched_source,start_col",
    [
        ("p!= variable", "p!= variable", 1),
        ("a(href != url)", "a(href != url)", 1),
        ("p !{interpolated}", "!{interpolated}", 3),
    ],
)
def testParseResults_whenPugExplicitUnescape_keepsFinding(
    lines: str, matched_source: str, start_col: int
) -> None:
    """A genuine Pug unescape finding is still reported."""
    json_output = {
        "path": "views/promotionVideo.pug",
        "results": [
            _template_explicit_unescape_vulnerability(
                lines, matched_source=matched_source, start_col=start_col
            )
        ],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Template Explicit Unescape"


NO_CSRF_EXEMPT_CHECK_ID = "python.django.security.audit.csrf-exempt.no-csrf-exempt"
NO_CSRF_EXEMPT_LINES = """@django_csrf.csrf_exempt
def acs(request):
    \"\"\"Returns token based on SAML response.\"\"\"
    try:
        req = prepare_django_request(request)
        saml_settings = public.prepare_setting(saml_config, organisation_model)
        auth = saml_auth_lib.OneLogin_Saml2_Auth(req, old_settings=saml_settings)
        auth.process_response()
        errors = auth.get_errors()
        if errors is not None and len(errors) == 0:
            response = auth.response_class(
                saml_settings, req["post_data"]["SAMLResponse"]
            )
            identity_providers = response.get_issuers()
            email = auth.get_nameid().lower()
            if _is_identity_provider_valid(saml_config, identity_providers) is True:
                return login_user(request, email)
    except Exception as e:
        logger.error("error %s", e)"""


def _no_csrf_exempt_vulnerability(
    lines: str = NO_CSRF_EXEMPT_LINES,
    *,
    function_name: str | None = "acs",
    check_id: str = NO_CSRF_EXEMPT_CHECK_ID,
    path: str = "reporting_engine/saml_auth/views.py",
) -> dict[str, Any]:
    """Build a no-csrf-exempt finding for the given matched lines."""
    extra: dict[str, Any] = {
        "message": (
            "Detected usage of @csrf_exempt, which indicates that there is no "
            "CSRF token set for this route."
        ),
        "lines": lines,
        "metadata": {
            "technology": ["django"],
            "impact": "MEDIUM",
            "references": ["https://owasp.org/Top10/A01_2021-Broken_Access_Control"],
        },
        "severity": "WARNING",
    }
    if function_name is not None:
        extra["metavars"] = {
            "$R": {
                "start": {"line": 89, "col": 5},
                "end": {"line": 89, "col": 5 + len(function_name)},
                "abstract_content": function_name,
            }
        }
    return {
        "check_id": check_id,
        "path": path,
        "start": {"line": 88, "col": 1},
        "end": {"line": 105, "col": 1},
        "extra": extra,
    }


def testIsSamlAcsNoCsrfExempt_whenTicketSnippet_returnsTrue() -> None:
    """A SAML ACS view with csrf_exempt is a protocol-required exemption."""
    vulnerability = _no_csrf_exempt_vulnerability()

    assert utils.is_saml_acs_no_csrf_exempt(vulnerability) is True


def testIsSamlAcsNoCsrfExempt_whenFunctionNameOnlyInLines_returnsTrue() -> None:
    """The decorated function name can come from the matched lines."""
    vulnerability = _no_csrf_exempt_vulnerability(function_name=None)

    assert utils.is_saml_acs_no_csrf_exempt(vulnerability) is True


def testIsSamlAcsNoCsrfExempt_whenSAMLNamedACSFunction_returnsTrue() -> None:
    """SAML-prefixed ACS handler names stay suppressed."""
    vulnerability = _no_csrf_exempt_vulnerability(
        NO_CSRF_EXEMPT_LINES.replace("def acs(", "def saml_acs(", 1),
        function_name="saml_acs",
    )

    assert utils.is_saml_acs_no_csrf_exempt(vulnerability) is True


@pytest.mark.parametrize(
    "lines",
    [
        "@django_csrf.csrf_exempt\ndef acs(request):\n    return login_user(request)",
        "@django_csrf.csrf_exempt\ndef submit(request):\n    return HttpResponse(request.POST['value'])",
        "@django_csrf.csrf_exempt\ndef acs(request):\n    result = helper.process_response()\n    return HttpResponse(result)",
        "@django_csrf.csrf_exempt\ndef acs(request):\n    data = request.POST['SAMLResponse']\n    return HttpResponse(data)",
        "@django_csrf.csrf_exempt\ndef dashboard(request):\n    auth = saml_auth_lib.OneLogin_Saml2_Auth(req)\n    auth.process_response()\n    return HttpResponse(auth.get_nameid())",
    ],
)
def testIsSamlAcsNoCsrfExempt_whenNotSamlAcsEndpoint_returnsFalse(lines: str) -> None:
    """Plain CSRF-exempt views and partial SAML shapes stay reportable."""
    vulnerability = _no_csrf_exempt_vulnerability(lines, function_name=None)

    assert utils.is_saml_acs_no_csrf_exempt(vulnerability) is False


def testIsSamlAcsNoCsrfExempt_whenMetavarNamesOtherFunction_returnsFalse() -> None:
    """The finding's captured function name must be an ACS handler."""
    vulnerability = _no_csrf_exempt_vulnerability(function_name="dashboard")

    assert utils.is_saml_acs_no_csrf_exempt(vulnerability) is False


def testIsSamlAcsNoCsrfExempt_whenOtherRule_returnsFalse() -> None:
    """Only the no-csrf-exempt rule is suppressed."""
    vulnerability = _no_csrf_exempt_vulnerability(
        check_id="python.django.security.audit.avoid-mark-safe.avoid-mark-safe"
    )

    assert utils.is_saml_acs_no_csrf_exempt(vulnerability) is False


def testIsSamlAcsNoCsrfExempt_whenLinesMissing_returnsFalse() -> None:
    """A finding without matched lines is never suppressed."""
    vulnerability = _no_csrf_exempt_vulnerability()
    vulnerability["extra"].pop("lines")

    assert utils.is_saml_acs_no_csrf_exempt(vulnerability) is False


def testIsSamlAcsNoCsrfExempt_whenExtraMissing_returnsFalse() -> None:
    """A finding without extra metadata is never suppressed."""
    vulnerability = _no_csrf_exempt_vulnerability()
    vulnerability.pop("extra")

    assert utils.is_saml_acs_no_csrf_exempt(vulnerability) is False


def testParseResults_whenSamlAcsNoCsrfExempt_suppressesFinding() -> None:
    """The SAML ACS CSRF-exempt finding is not reported."""
    json_output = {
        "path": "reporting_engine/saml_auth/views.py",
        "results": [_no_csrf_exempt_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenOtherCsrfExemptView_keepsFinding() -> None:
    """A regular CSRF-exempt view is still reported."""
    lines = (
        "@django_csrf.csrf_exempt\n"
        "def submit(request):\n"
        "    return HttpResponse(request.POST['value'])"
    )
    json_output = {
        "path": "reporting_engine/web/views.py",
        "results": [_no_csrf_exempt_vulnerability(lines, function_name="submit")],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "No Csrf Exempt"


UNKNOWN_VALUE_WITH_SCRIPT_TAG_CHECK_ID = (
    "javascript.lang.security.audit.unknown-value-with-script-tag."
    "unknown-value-with-script-tag"
)
UNKNOWN_VALUE_WITH_SCRIPT_TAG_LINES = "const series = withFieldConfig([services], {"


def _unknown_value_with_script_tag_vulnerability(
    path: str | None,
    *,
    check_id: str = UNKNOWN_VALUE_WITH_SCRIPT_TAG_CHECK_ID,
    lines: str = UNKNOWN_VALUE_WITH_SCRIPT_TAG_LINES,
) -> dict[str, Any]:
    """Build an unknown-value-with-script-tag finding for the given path."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 781, "col": 37},
        "end": {"line": 781, "col": 37 + len("services")},
        "extra": {
            "message": (
                "Cannot determine what 'services' is and it is used with a "
                "'<script>' tag. This could be susceptible to cross-site "
                "scripting (XSS). Ensure 'services' is not externally "
                "controlled, or sanitize this data."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["javascript", "typescript"],
                "impact": "LOW",
                "references": [],
            },
            "fix": "",
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


def testIsUnitTestFileUnknownValueWithScriptTag_whenJestTestFile_returnsTrue() -> None:
    """A Jest *.test.ts fixture file is not runtime code."""
    path = "grafana/public/app/plugins/panel/text/v2/renderContent.test.ts"
    vulnerability = _unknown_value_with_script_tag_vulnerability(path)

    assert (
        utils.is_unit_test_file_unknown_value_with_script_tag(vulnerability, path)
        is True
    )


@pytest.mark.parametrize(
    "path",
    [
        "src/renderContent.test.js",
        "src/renderContent.test.jsx",
        "src/renderContent.test.tsx",
        "src/renderContent.spec.js",
        "src/renderContent.spec.ts",
        "src/renderContent.test.mjs",
        "src/renderContent.test.cjs",
        "src/renderContent.test.mts",
        "src/renderContent.test.cts",
        "src/__tests__/renderContent.ts",
        "src/__test__/renderContent.js",
        "/code/grafana_abc123/public/renderContent.test.ts",
    ],
)
def testIsUnitTestFileUnknownValueWithScriptTag_whenUnitTestPath_returnsTrue(
    path: str,
) -> None:
    """JavaScript/TypeScript unit-test paths are suppressed."""
    vulnerability = _unknown_value_with_script_tag_vulnerability(path)

    assert (
        utils.is_unit_test_file_unknown_value_with_script_tag(vulnerability, path)
        is True
    )


@pytest.mark.parametrize(
    "path",
    [
        "grafana/public/app/plugins/panel/text/v2/renderContent.ts",
        "src/renderContent.tsx",
        "src/renderContent.js",
        "src/contest.js",
        "src/testing/renderContent.ts",
        "src/renderContent.test.ts.bak",
        "src/renderContent.test.helper.ts",
        "src/testRenderer.ts",
        "packages/runtime/renderContent.ts",
    ],
)
def testIsUnitTestFileUnknownValueWithScriptTag_whenRuntimePath_returnsFalse(
    path: str,
) -> None:
    """Runtime files remain reportable."""
    vulnerability = _unknown_value_with_script_tag_vulnerability(path)

    assert (
        utils.is_unit_test_file_unknown_value_with_script_tag(vulnerability, path)
        is False
    )


def testIsUnitTestFileUnknownValueWithScriptTag_whenOtherRule_returnsFalse() -> None:
    """Only unknown-value-with-script-tag is suppressed inside a test file."""
    path = "grafana/public/app/plugins/panel/text/v2/renderContent.test.ts"
    vulnerability = _unknown_value_with_script_tag_vulnerability(
        path,
        check_id="javascript.lang.security.audit.detect-eval-with-expression.eval",
    )

    assert (
        utils.is_unit_test_file_unknown_value_with_script_tag(vulnerability, path)
        is False
    )


def testIsUnitTestFileUnknownValueWithScriptTag_whenPathMissing_returnsFalse() -> None:
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _unknown_value_with_script_tag_vulnerability(
        "grafana/public/app/plugins/panel/text/v2/renderContent.test.ts"
    )

    assert (
        utils.is_unit_test_file_unknown_value_with_script_tag(vulnerability, "")
        is False
    )


def testIsUnitTestFileUnknownValueWithScriptTag_whenRuleMissing_returnsFalse() -> None:
    """A missing rule id is never suppressed."""
    path = "grafana/public/app/plugins/panel/text/v2/renderContent.test.ts"
    vulnerability = _unknown_value_with_script_tag_vulnerability(path)
    del vulnerability["check_id"]

    assert (
        utils.is_unit_test_file_unknown_value_with_script_tag(vulnerability, path)
        is False
    )


def testParseResults_whenUnknownValueWithScriptTagInTestFile_suppressesFinding() -> (
    None
):
    """The reported Jest unit-test fixture is suppressed end to end."""
    path = "grafana/public/app/plugins/panel/text/v2/renderContent.test.ts"
    json_output = {
        "results": [_unknown_value_with_script_tag_vulnerability(path)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenFileScanTestFile_suppressesFinding() -> None:
    """A file scan carries the test-file path on the top-level json output."""
    path = "src/renderContent.test.ts"
    json_output = {
        "path": path,
        "results": [_unknown_value_with_script_tag_vulnerability(None)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenUnknownValueWithScriptTagInRuntimeFile_keepsFinding() -> None:
    """The same rule in runtime code stays reported."""
    path = "grafana/public/app/plugins/panel/text/v2/renderContent.ts"
    json_output = {
        "results": [_unknown_value_with_script_tag_vulnerability(path)],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Unknown Value With Script Tag"


def testParseResults_whenOtherRuleInTestFile_keepsFinding() -> None:
    """Another rule in a test file stays reported."""
    path = "grafana/public/app/plugins/panel/text/v2/renderContent.test.ts"
    vulnerability = _unknown_value_with_script_tag_vulnerability(
        path,
        check_id="javascript.lang.security.audit.detect-eval-with-expression.eval",
    )
    json_output = {"results": [vulnerability]}

    result = list(utils.parse_results(json_output))

    assert len(result) == 1


NON_LITERAL_IMPORT_CHECK_ID = (
    "python.lang.security.audit.non-literal-import.non-literal-import"
)
NON_LITERAL_IMPORT_CALL = (
    'importlib.import_module(f"steps.{path.parent.name}.{path.stem}")'
)


def _non_literal_import_vulnerability(
    call: str = NON_LITERAL_IMPORT_CALL,
    *,
    check_id: str = NON_LITERAL_IMPORT_CHECK_ID,
    path: str | None = "indonesia/deploy.py",
) -> dict[str, Any]:
    """Build a semgrep non-literal-import finding for the given call source."""
    prefix = "            module = "
    lines = f"{prefix}{call}"
    start_col = len(prefix.encode("utf-8")) + 1
    end_col = start_col + len(call.encode("utf-8"))
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 229, "col": start_col},
        "end": {"line": 229, "col": end_col},
        "extra": {
            "message": (
                "Untrusted user input in `importlib.import_module()` function "
                "allows an attacker to load arbitrary code. Avoid dynamic values "
                "in `importlib.import_module()` or use a whitelist to prevent "
                "running untrusted code."
            ),
            "lines": lines,
            "metavars": {
                "$NAME": {
                    "start": {"line": 229, "col": start_col + 24},
                    "end": {"line": 229, "col": end_col - 1},
                    "abstract_content": 'f"steps.path.parent.name.path.stem"',
                }
            },
            "metadata": {
                "technology": ["python"],
                "impact": "MEDIUM",
                "references": [],
            },
            "severity": "WARNING",
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


def testIsLocalPathModuleNonLiteralImport_whenTicketSnippet_returnsTrue() -> None:
    """The reported local step loader module name is suppressed."""
    vulnerability = _non_literal_import_vulnerability()

    assert utils.is_local_path_module_non_literal_import(vulnerability) is True


def testIsLocalPathModuleNonLiteralImport_whenStepPathVariable_returnsTrue() -> None:
    """Any single path variable's parent name and stem form the local path."""
    vulnerability = _non_literal_import_vulnerability(
        'importlib.import_module(f"steps.{step_path.parent.name}.{step_path.stem}")'
    )

    assert utils.is_local_path_module_non_literal_import(vulnerability) is True


def testIsLocalPathModuleNonLiteralImport_whenMultilineCall_returnsTrue() -> None:
    """A multiline local step loader call is still suppressed."""
    lines = (
        "            module = importlib.import_module(\n"
        '                f"steps.{path.parent.name}.{path.stem}"\n'
        "            )"
    )
    vulnerability = _non_literal_import_vulnerability()
    vulnerability["end"] = {"line": 231, "col": 14}
    vulnerability["extra"]["lines"] = lines

    assert utils.is_local_path_module_non_literal_import(vulnerability) is True


@pytest.mark.parametrize(
    "call",
    [
        'importlib.import_module(f"plugins.{name}")',
        "importlib.import_module(user_input)",
        'importlib.import_module(f"steps.{path.stem}")',
        'importlib.import_module(f"steps.{path.parent.name}.{user_input}")',
        'importlib.import_module(f"steps.{path.parent}.{path.stem}")',
        'importlib.import_module(f"steps/{path.parent.name}/{path.stem}")',
        'importlib.import_module("steps." + f"{path.parent.name}.{path.stem}")',
        'importlib.import_module(f"steps.{other.parent.name}.{path.stem}")',
        'importlib.import_module(f"steps.{path.parent.name}.{path.stem}", "steps")',
        'importlib.import_module(f"steps.{path.parent.name}.{path.stem}", package="steps")',
        'importlib.import_module(f"steps.{Path(fname).parent.name}.{path.stem}")',
        'importlib.import_module(f"steps.{path.parent.name}.{path.stem!r}")',
        'importlib.import_module(f"steps.{path.parent.name}.{path.stem:>4}")',
        'importlib.import_module("{}.{}".format(path.parent.name, path.stem))',
        'importlib.import_module(name=f"steps.{path.parent.name}.{path.stem}")',
        'import_module(f"steps.{path.parent.name}.{path.stem}")',
    ],
)
def testIsLocalPathModuleNonLiteralImport_whenDynamicImport_returnsFalse(
    call: str,
) -> None:
    """Genuine dynamic imports are still reported."""
    vulnerability = _non_literal_import_vulnerability(call)

    assert utils.is_local_path_module_non_literal_import(vulnerability) is False


def testIsLocalPathModuleNonLiteralImport_whenOtherRule_returnsFalse() -> None:
    """Only the non-literal-import rule is suppressed."""
    vulnerability = _non_literal_import_vulnerability(
        check_id="python.lang.security.audit.non-literal-require.non-literal-require"
    )

    assert utils.is_local_path_module_non_literal_import(vulnerability) is False


def testIsLocalPathModuleNonLiteralImport_whenBoundsMissing_returnsFalse() -> None:
    """Missing match bounds cannot establish the local path shape."""
    vulnerability = _non_literal_import_vulnerability()
    vulnerability.pop("end")

    assert utils.is_local_path_module_non_literal_import(vulnerability) is False


def testParseResults_whenLocalPathModule_emitsNoVulnerability() -> None:
    """The exact local step loader finding is not reported."""
    json_output = {
        "path": "indonesia/deploy.py",
        "results": [_non_literal_import_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenDynamicImportNonLiteral_keepsFinding() -> None:
    """A genuine dynamic import is still reported."""
    json_output = {
        "path": "indonesia/deploy.py",
        "results": [
            _non_literal_import_vulnerability(
                'importlib.import_module(f"plugins.{plugin_name}")'
            )
        ],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Non Literal Import"


@pytest.mark.parametrize(
    "source",
    [
        "importlib.import_module(",
        'importlib.import_module(f"steps.{path.parent.name}.{path.stem}")\x00',
        (
            "importlib.import_module("
            + "(" * 2000
            + 'f"steps.{path.parent.name}.{path.stem}"'
            + ")" * 2000
            + ")"
        ),
    ],
)
def testIsLocalPathModuleNonLiteralImport_whenUnparseableSource_returnsFalse(
    source: str,
) -> None:
    """Malformed, null-byte or deeply nested source declines suppression safely."""
    vulnerability = _non_literal_import_vulnerability()
    vulnerability["extra"]["lines"] = source
    vulnerability["start"] = {"line": 229, "col": 1}
    vulnerability["end"] = {"line": 229, "col": len(source.encode("utf-8")) + 1}

    assert utils.is_local_path_module_non_literal_import(vulnerability) is False


@pytest.mark.parametrize(
    "exception",
    [SyntaxError, ValueError, RecursionError, MemoryError],
)
def testIsLocalPathModuleNonLiteralImport_whenAstParseRaises_returnsFalse(
    exception: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any source-parsing failure declines suppression instead of aborting."""

    def raising_parse(*args: Any, **kwargs: Any) -> Any:
        raise exception("unparseable source")

    monkeypatch.setattr(ast, "parse", raising_parse)
    vulnerability = _non_literal_import_vulnerability()

    assert utils.is_local_path_module_non_literal_import(vulnerability) is False


EXTENDS_CUSTOM_EXPRESSION_CHECK_ID = (
    "python.django.security.audit.extends-custom-expression.extends-custom-expression"
)
BTRIM_EXTENDS_CUSTOM_EXPRESSION_LINES = (
    "class _BTrim(db_models.Func):\n"
    '    function = "BTRIM"\n'
    "    output_field = db_models.TextField()"
)
CUSTOM_AS_SQL_EXPRESSION_LINES = (
    "class _UnsafeExpression(db_models.Func):\n"
    '    function = "LOWER"\n'
    "    output_field = db_models.TextField()\n"
    "\n"
    "    def as_sql(self, compiler, connection):\n"
    '        return f"LOWER({self.source})", []'
)
CUSTOM_TEMPLATE_EXPRESSION_LINES = (
    "class SHA256Hex(models.Func):\n"
    '    function = "encode"\n'
    "    template = (\n"
    "        \"%(function)s(sha256(%(expressions)s::bytea), 'hex')\"\n"
    "    )\n"
    "    output_field = models.CharField(max_length=64)"
)


def _extends_custom_expression_vulnerability(
    lines: str,
    *,
    check_id: str = EXTENDS_CUSTOM_EXPRESSION_CHECK_ID,
) -> dict[str, Any]:
    """Build an extends-custom-expression finding for the given class source."""
    source_lines = lines.splitlines() or [""]
    return {
        "check_id": check_id,
        "start": {"line": 33, "col": 1},
        "end": {
            "line": 32 + len(source_lines),
            "col": len(source_lines[-1].encode("utf-8")) + 1,
        },
        "path": "reporting_engine/scanstore/schemas/tree_order.py",
        "extra": {
            "message": (
                "Found extension of custom expression: _BTrim. Extending "
                "expressions in this way could inadvertently lead to a SQL "
                "injection vulnerability, which can result in attackers "
                "exfiltrating sensitive data. Instead, ensure no user input "
                "enters this function or that user input is properly sanitized."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["django"],
                "impact": "HIGH",
                "references": [],
            },
            "severity": "WARNING",
        },
    }


@pytest.mark.parametrize(
    "lines",
    [
        BTRIM_EXTENDS_CUSTOM_EXPRESSION_LINES,
        (
            "class _RegexpReplace(db_models.Func):\n"
            '    function = "REGEXP_REPLACE"\n'
            "    output_field = db_models.TextField()"
        ),
        (
            "class _Now(db_models.Func):\n"
            '    function = "NOW"\n'
            "    output_field = db_models.DateTimeField()"
        ),
        (
            "class _Documented(db_models.Func):\n"
            '    """Static SQL function wrapper."""\n'
            '    function = "pg_catalog.btrim"\n'
            "    output_field = db_models.TextField()"
        ),
        (
            "    class _Nested(db_models.Func):\n"
            '        function = "BTRIM"\n'
            "        output_field = db_models.TextField()"
        ),
        (
            "class _PlainFunc(Func):\n"
            '    function = "BTRIM"\n'
            "    output_field = db_models.TextField()"
        ),
    ],
)
def testIsStaticSqlFunctionExtendsCustomExpression_whenStaticWrapper_returnsTrue(
    lines: str,
) -> None:
    """A plain Func wrapper with a literal function name is not an SQL sink."""
    vulnerability = _extends_custom_expression_vulnerability(lines)

    assert utils.is_static_sql_function_extends_custom_expression(vulnerability) is True


@pytest.mark.parametrize(
    "lines",
    [
        CUSTOM_AS_SQL_EXPRESSION_LINES,
        CUSTOM_TEMPLATE_EXPRESSION_LINES,
        (
            "class _DynamicFunction(db_models.Func):\n"
            "    function = configured_function\n"
            "    output_field = db_models.TextField()"
        ),
        (
            "class _SqlFragment(db_models.Func):\n"
            '    function = "BTRIM; DROP TABLE users"\n'
            "    output_field = db_models.TextField()"
        ),
        (
            "class _ExtraAttribute(db_models.Func):\n"
            '    function = "BTRIM"\n'
            "    output_field = db_models.TextField()\n"
            "    extra = {'params': user_input}"
        ),
        ('class _FunctionOnly(db_models.Func):\n    function = "BTRIM"'),
        (
            "class _ExpressionBase(db_models.Expression):\n"
            '    function = "BTRIM"\n'
            "    output_field = db_models.TextField()"
        ),
        "class _BTrim(db_models.Func): pass",
        "class _Broken(db_models.Func)",
        "x = 1",
        (
            "class _BTrimWithMixin(db_models.Func, SqlMixin):\n"
            '    function = "BTRIM"\n'
            "    output_field = db_models.TextField()"
        ),
        (
            "class _BTrimMixinFirst(SqlMixin, db_models.Func):\n"
            '    function = "BTRIM"\n'
            "    output_field = db_models.TextField()"
        ),
        (
            "@register_expression\n"
            "class _Decorated(db_models.Func):\n"
            '    function = "BTRIM"\n'
            "    output_field = db_models.TextField()"
        ),
        (
            "class _WithMetaclass(db_models.Func, metaclass=ExpressionMeta):\n"
            '    function = "BTRIM"\n'
            "    output_field = db_models.TextField()"
        ),
        (
            "class _GenericBase(GenericBase[db_models.Func]):\n"
            '    function = "BTRIM"\n'
            "    output_field = db_models.TextField()"
        ),
    ],
)
def testIsStaticSqlFunctionExtendsCustomExpression_whenCustomSql_returnsFalse(
    lines: str,
) -> None:
    """Classes that can build SQL or are not static Func wrappers stay reported."""
    vulnerability = _extends_custom_expression_vulnerability(lines)

    assert (
        utils.is_static_sql_function_extends_custom_expression(vulnerability) is False
    )


def testIsStaticSqlFunctionExtendsCustomExpression_whenOtherRule_returnsFalse() -> None:
    """Only the extends-custom-expression rule is suppressed."""
    vulnerability = _extends_custom_expression_vulnerability(
        BTRIM_EXTENDS_CUSTOM_EXPRESSION_LINES,
        check_id="python.django.security.audit.custom-expression-as-sql.custom-expression-as-sql",
    )

    assert (
        utils.is_static_sql_function_extends_custom_expression(vulnerability) is False
    )


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(lambda v: v.pop("extra"), id="missing-extra"),
        pytest.param(lambda v: v["extra"].pop("lines"), id="missing-lines"),
        pytest.param(lambda v: v["extra"].__setitem__("lines", None), id="null-lines"),
    ],
)
def testIsStaticSqlFunctionExtendsCustomExpression_whenMetadataMissing_returnsFalse(
    mutation: Any,
) -> None:
    """Missing match lines cannot establish the static wrapper shape."""
    vulnerability = _extends_custom_expression_vulnerability(
        BTRIM_EXTENDS_CUSTOM_EXPRESSION_LINES
    )
    mutation(vulnerability)

    assert (
        utils.is_static_sql_function_extends_custom_expression(vulnerability) is False
    )


@pytest.mark.parametrize(
    "lines",
    [
        BTRIM_EXTENDS_CUSTOM_EXPRESSION_LINES,
        (
            "class _RegexpReplace(db_models.Func):\n"
            '    function = "REGEXP_REPLACE"\n'
            "    output_field = db_models.TextField()"
        ),
    ],
)
def testParseResults_whenStaticSqlFunctionExtendsCustomExpression_suppressesFinding(
    lines: str,
) -> None:
    """The ticket's static Func wrapper finding is not reported."""
    json_output = {
        "results": [_extends_custom_expression_vulnerability(lines)],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "lines",
    [
        CUSTOM_AS_SQL_EXPRESSION_LINES,
        CUSTOM_TEMPLATE_EXPRESSION_LINES,
    ],
)
def testParseResults_whenCustomExpressionBuildsSql_keepsFinding(lines: str) -> None:
    """Custom SQL-building expression classes remain reported."""
    json_output = {
        "results": [_extends_custom_expression_vulnerability(lines)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Extends Custom Expression"


@pytest.mark.parametrize(
    "lines",
    [
        (
            "class _NullByte(db_models.Func):\n"
            '    function = "BTRIM"\x00\n'
            "    output_field = db_models.TextField()"
        ),
        (
            "class _DeeplyNested(db_models.Func):\n"
            "    function = " + "(" * 2000 + '"BTRIM"' + ")" * 2000
        ),
    ],
)
def testIsStaticSqlFunctionExtendsCustomExpression_whenUnparseableSource_returnsFalse(
    lines: str,
) -> None:
    """Malformed, null-byte or deeply nested class source declines suppression."""
    vulnerability = _extends_custom_expression_vulnerability(lines)

    assert (
        utils.is_static_sql_function_extends_custom_expression(vulnerability) is False
    )


@pytest.mark.parametrize(
    "exception",
    [SyntaxError, ValueError, RecursionError, MemoryError],
)
def testIsStaticSqlFunctionExtendsCustomExpression_whenAstParseRaises_returnsFalse(
    exception: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any source-parsing failure declines suppression instead of aborting."""

    def raising_parse(*args: Any, **kwargs: Any) -> Any:
        raise exception("unparseable source")

    vulnerability = _extends_custom_expression_vulnerability(
        BTRIM_EXTENDS_CUSTOM_EXPRESSION_LINES
    )
    monkeypatch.setattr(ast, "parse", raising_parse)

    assert (
        utils.is_static_sql_function_extends_custom_expression(vulnerability) is False
    )


AVOID_QUERY_SET_EXTRA_CHECK_ID = (
    "python.django.security.audit.query-set-extra.avoid-query-set-extra"
)
AVOID_QUERY_SET_EXTRA_SOURCE = (
    "scans.extra(\n"
    '        select={"risk_rating_index": CASE_SQL}, order_by=["risk_rating_index"]\n'
    "    )"
)


def _avoid_query_set_extra_vulnerability(
    source: str = AVOID_QUERY_SET_EXTRA_SOURCE,
    *,
    check_id: str | None = AVOID_QUERY_SET_EXTRA_CHECK_ID,
) -> dict[str, Any]:
    """Build an avoid-query-set-extra finding for the given call source."""
    source_lines = source.splitlines() or [""]
    vulnerability: dict[str, Any] = {
        "start": {"line": 204, "col": 1},
        "end": {
            "line": 203 + len(source_lines),
            "col": len(source_lines[-1].encode("utf-8")) + 1,
        },
        "path": "reporting_engine/alerts/org_summary_alert/org_summary.py",
        "extra": {
            "message": (
                "QuerySet.extra' does not provide safeguards against SQL injection "
                "and requires very careful use. SQL injection can lead to critical "
                "data being stolen by attackers. Instead of using '.extra', use the "
                "Django ORM and parameterized queries such as "
                "`People.objects.get(name='Bob')`."
            ),
            "lines": source,
            "metadata": {
                "technology": ["django"],
                "impact": "HIGH",
                "references": [],
            },
            "severity": "WARNING",
        },
    }
    if check_id is not None:
        vulnerability["check_id"] = check_id
    return vulnerability


@pytest.mark.parametrize(
    "source",
    [
        AVOID_QUERY_SET_EXTRA_SOURCE,
        'scans.extra(select={"risk_rating_index": RISK_ORDER_SQL})',
        (
            'scans.extra(select={"risk_rating_index": "static sql"}, '
            'order_by=("risk_rating_index",))'
        ),
        (
            "scans.extra(\n"
            '    order_by=["risk_rating_index"],\n'
            '    select={"risk_rating_index": CASE_SQL},\n'
            ")"
        ),
    ],
)
def testIsStaticSelectAvoidQuerySetExtra_whenStaticSelect_returnsTrue(
    source: str,
) -> None:
    """Static select mappings with fixed ordering are not SQL injection sinks."""
    vulnerability = _avoid_query_set_extra_vulnerability(source)

    assert utils.is_static_select_avoid_query_set_extra(vulnerability) is True


def testIsStaticSelectAvoidQuerySetExtra_whenTicketFullLines_returnsTrue() -> None:
    """The ticket's exact opengrep span, including the assignment prefix, works."""
    lines = (
        "    scans = scans.extra(\n"
        '        select={"risk_rating_index": CASE_SQL}, order_by=["risk_rating_index"]\n'
        "    )"
    )
    vulnerability = _avoid_query_set_extra_vulnerability(lines)
    vulnerability["start"] = {"line": 204, "col": 13}
    vulnerability["end"] = {"line": 206, "col": 6}

    assert utils.is_static_select_avoid_query_set_extra(vulnerability) is True


@pytest.mark.parametrize(
    "source",
    [
        (
            'scans.extra(select={"risk_rating_index": risk_order_sql}, '
            'order_by=["risk_rating_index"])'
        ),
        (
            'scans.extra(select={"risk_rating_index": CASE_SQL + user_input}, '
            'order_by=["risk_rating_index"])'
        ),
        (
            'scans.extra(select={"risk_rating_index": f"{CASE_SQL}{user_order}"}, '
            'order_by=["risk_rating_index"])'
        ),
        (
            'scans.extra(select={"risk_rating_index": CASE_SQL, '
            '"other": dynamic_column}, order_by=["risk_rating_index"])'
        ),
        ('scans.extra(select={"risk_rating_index": CASE_SQL}, order_by=[user_order])'),
        'scans.extra(select={"risk_rating_index": CASE_SQL}, order_by=order_by)',
        (
            'scans.extra(select={"risk_rating_index": CASE_SQL}, '
            'order_by="risk_rating_index")'
        ),
        ('scans.extra(select={column_name: CASE_SQL}, order_by=["risk_rating_index"])'),
        ('scans.extra(select={"risk_rating_index": CASE_SQL}, where=[user_filter])'),
        ('scans.extra(select={"risk_rating_index": CASE_SQL}, params=[user_input])'),
        ('scans.extra(select={"risk_rating_index": CASE_SQL}, tables=[user_table])'),
        (
            'scans.extra(select={"risk_rating_index": CASE_SQL}, '
            "select_params=[user_input])"
        ),
        'scans.extra({"risk_rating_index": CASE_SQL})',
        ('scans.extra(select={"risk_rating_index": CASE_SQL}, **extra_kwargs)'),
        'scans.extra(select=select_mapping, order_by=["risk_rating_index"])',
        'scans.extra(order_by=["risk_rating_index"])',
        "scans.extra(select={})",
        'extra(select={"risk_rating_index": CASE_SQL})',
        (
            'scans.extra(select={**other_select, "risk_rating_index": CASE_SQL}, '
            'order_by=["risk_rating_index"])'
        ),
        "this is not python code",
    ],
)
def testIsStaticSelectAvoidQuerySetExtra_whenDynamicOrUnsafe_returnsFalse(
    source: str,
) -> None:
    """Dynamic values, ordering and other extra arguments stay reportable."""
    vulnerability = _avoid_query_set_extra_vulnerability(source)

    assert utils.is_static_select_avoid_query_set_extra(vulnerability) is False


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(lambda v: v.pop("extra"), id="missing-extra"),
        pytest.param(lambda v: v["extra"].pop("lines"), id="missing-lines"),
        pytest.param(lambda v: v["extra"].__setitem__("lines", None), id="null-lines"),
        pytest.param(lambda v: v.pop("start"), id="missing-start"),
        pytest.param(lambda v: v.pop("end"), id="missing-end"),
        pytest.param(lambda v: v.pop("check_id"), id="missing-check-id"),
    ],
)
def testIsStaticSelectAvoidQuerySetExtra_whenMetadataMissing_returnsFalse(
    mutation: Any,
) -> None:
    """Missing match metadata cannot establish the static select shape."""
    vulnerability = _avoid_query_set_extra_vulnerability()
    mutation(vulnerability)

    assert utils.is_static_select_avoid_query_set_extra(vulnerability) is False


def testIsStaticSelectAvoidQuerySetExtra_whenOtherRule_returnsFalse() -> None:
    """Only avoid-query-set-extra findings are suppressed."""
    vulnerability = _avoid_query_set_extra_vulnerability(
        check_id="python.django.security.audit.custom-expression-as-sql.custom-expression-as-sql",
    )

    assert utils.is_static_select_avoid_query_set_extra(vulnerability) is False


@pytest.mark.parametrize(
    "source",
    [
        'scans.extra(select={"risk_rating_index": CASE_SQL\x00})',
        "scans.extra(select={" + "(" * 2000 + "CASE_SQL" + ")" * 2000 + "})",
    ],
)
def testIsStaticSelectAvoidQuerySetExtra_whenUnparseableSource_returnsFalse(
    source: str,
) -> None:
    """Null bytes or deeply nested source decline suppression."""
    vulnerability = _avoid_query_set_extra_vulnerability(source)

    assert utils.is_static_select_avoid_query_set_extra(vulnerability) is False


@pytest.mark.parametrize(
    "exception",
    [SyntaxError, ValueError, RecursionError, MemoryError],
)
def testIsStaticSelectAvoidQuerySetExtra_whenAstParseRaises_returnsFalse(
    exception: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any source-parsing failure declines suppression instead of aborting."""

    def raising_parse(*args: Any, **kwargs: Any) -> Any:
        raise exception("unparseable source")

    vulnerability = _avoid_query_set_extra_vulnerability()
    monkeypatch.setattr(ast, "parse", raising_parse)

    assert utils.is_static_select_avoid_query_set_extra(vulnerability) is False


def testParseResults_whenStaticSelectAvoidQuerySetExtra_suppressesFinding() -> None:
    """The ticket's static select mapping finding is not reported."""
    json_output = {
        "results": [_avoid_query_set_extra_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "source",
    [
        (
            'scans.extra(select={"risk_rating_index": risk_order_sql}, '
            'order_by=["risk_rating_index"])'
        ),
        ('scans.extra(select={"risk_rating_index": CASE_SQL}, where=[user_filter])'),
    ],
)
def testParseResults_whenDynamicQuerySetExtra_keepsFinding(source: str) -> None:
    """Dynamic select values or unsafe extra keywords remain reported."""
    json_output = {
        "results": [_avoid_query_set_extra_vulnerability(source)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Avoid Query Set Extra"


DETECT_CHILD_PROCESS_CHECK_ID = (
    "javascript.lang.security.detect-child-process.detect-child-process"
)
GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH = (
    "grafana/packages/grafana-api-clients/src/generator/commands.ts"
)
DETECT_CHILD_PROCESS_LINES = (
    "    execSync(variant.generateCommand, { stdio: 'inherit', cwd: basePath });"
)
DETECT_CHILD_PROCESS_RUN_OR_WARN_LINES = "    execSync(command, { cwd });"


def _detect_child_process_vulnerability(
    path: str | None,
    *,
    check_id: str = DETECT_CHILD_PROCESS_CHECK_ID,
    lines: str = DETECT_CHILD_PROCESS_LINES,
    function_argument: str = "variant",
    command: str = "variant.generateCommand",
) -> dict[str, Any]:
    """Build a semgrep detect-child-process taint finding."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 40, "col": 14},
        "end": {"line": 40, "col": 14 + len(command)},
        "extra": {
            "message": (
                "Detected calls to child_process from a function argument "
                f"`{function_argument}`. This could lead to a command injection "
                "if the input is user controllable. Try to avoid calls to "
                "child_process, and if it is needed ensure user input is "
                "correctly sanitized or sandboxed. "
            ),
            "lines": lines,
            "metavars": {
                "$FUNC": {
                    "start": {"line": 37, "col": 51},
                    "end": {"line": 37, "col": 51 + len(function_argument)},
                    "abstract_content": function_argument,
                },
                "$CMD": {
                    "start": {"line": 40, "col": 14},
                    "end": {"line": 40, "col": 14 + len(command)},
                    "abstract_content": command,
                },
            },
            "metadata": {
                "technology": ["javascript", "typescript"],
                "impact": "HIGH",
                "references": [],
            },
            "severity": "ERROR",
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


def testIsBuildTimeCodegenDetectChildProcess_whenGeneratorCommandsPath_returnsTrue() -> (
    None
):
    """The Grafana API client generator commands file is build-time tooling."""
    path = GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH
    vulnerability = _detect_child_process_vulnerability(path)

    assert utils.is_build_time_codegen_detect_child_process(vulnerability, path) is True


@pytest.mark.parametrize(
    "path",
    [
        "packages/grafana-api-clients/src/generator/commands.ts",
        "grafana/packages/grafana-api-clients/src/generator/commands.ts",
        "/code/grafana-main-4f26a4c6e42b-clean/packages/grafana-api-clients/src/generator/commands.ts",
        "grafana-main-4f26a4c6e42b-clean/packages/grafana-api-clients/src/generator/commands.ts",
    ],
)
def testIsBuildTimeCodegenDetectChildProcess_whenGeneratorPathVariant_returnsTrue(
    path: str,
) -> None:
    """Archive and checkout prefixes keep the generator commands path."""
    vulnerability = _detect_child_process_vulnerability(path)

    assert utils.is_build_time_codegen_detect_child_process(vulnerability, path) is True


@pytest.mark.parametrize(
    "path",
    [
        "grafana/packages/grafana-api-clients/src/generator/commands.ts.bak",
        "grafana/packages/grafana-api-clients/src/generator/commands.js",
        "grafana/packages/grafana-api-clients/src/generator/commands.test.ts",
        "grafana/packages/grafana-api-clients/src/generator/generate.ts",
        "grafana/packages/grafana-api-clients/src/generator/other/commands.ts",
        "grafana/packages/grafana-api-clients/src/commands.ts",
        "grafana/packages/grafana-api-clients/src/generator/command.ts",
        "grafana/packages/other-package/src/generator/commands.ts",
        "grafana/public/app/features/commands.ts",
        "grafana/pkg/services/commands.ts",
    ],
)
def testIsBuildTimeCodegenDetectChildProcess_whenOtherPath_returnsFalse(
    path: str,
) -> None:
    """Other generator and runtime files remain reportable."""
    vulnerability = _detect_child_process_vulnerability(path)

    assert (
        utils.is_build_time_codegen_detect_child_process(vulnerability, path) is False
    )


def testIsBuildTimeCodegenDetectChildProcess_whenOtherRule_returnsFalse() -> None:
    """Only detect-child-process is suppressed inside the generator file."""
    path = GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH
    vulnerability = _detect_child_process_vulnerability(
        path,
        check_id="javascript.browser.security.eval-detected.eval-detected",
    )

    assert (
        utils.is_build_time_codegen_detect_child_process(vulnerability, path) is False
    )


def testIsBuildTimeCodegenDetectChildProcess_whenPathMissing_returnsFalse() -> None:
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _detect_child_process_vulnerability(None)

    assert utils.is_build_time_codegen_detect_child_process(vulnerability, "") is False


def testIsBuildTimeCodegenDetectChildProcess_whenRuleMissing_returnsFalse() -> None:
    """A missing rule id is never suppressed."""
    path = GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH
    vulnerability = _detect_child_process_vulnerability(path)
    del vulnerability["check_id"]

    assert (
        utils.is_build_time_codegen_detect_child_process(vulnerability, path) is False
    )


@pytest.mark.parametrize(
    ("lines", "function_argument", "command"),
    [
        (DETECT_CHILD_PROCESS_LINES, "variant", "variant.generateCommand"),
        (DETECT_CHILD_PROCESS_RUN_OR_WARN_LINES, "command", "command"),
    ],
)
def testParseResults_whenBuildTimeCodegenDetectChildProcess_suppressesFinding(
    lines: str,
    function_argument: str,
    command: str,
) -> None:
    """The generator's child_process findings are suppressed end to end."""
    path = GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH
    json_output = {
        "results": [
            _detect_child_process_vulnerability(
                path,
                lines=lines,
                function_argument=function_argument,
                command=command,
            )
        ],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenFileScanGeneratorCommands_suppressesFinding() -> None:
    """A file scan carries the generator path on the top-level json output."""
    json_output = {
        "path": GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH,
        "results": [_detect_child_process_vulnerability(None)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenBareCheckIdInGeneratorCommands_suppressesFinding() -> None:
    """Local opengrep emits the bare detect-child-process rule id."""
    path = GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH
    json_output = {
        "results": [
            _detect_child_process_vulnerability(path, check_id="detect-child-process")
        ],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "path",
    [
        "grafana/pkg/services/commands.ts",
        "grafana/packages/grafana-api-clients/src/generator/generate.ts",
    ],
)
def testParseResults_whenRuntimeDetectChildProcess_keepsFinding(path: str) -> None:
    """The same rule in runtime or another generator file stays reported."""
    json_output = {
        "results": [
            _detect_child_process_vulnerability(
                path,
                lines="    execSync(userInput);",
                function_argument="userInput",
                command="userInput",
            )
        ],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Detect Child Process"


def testParseResults_whenOtherRuleInGeneratorCommands_keepsFinding() -> None:
    """Another rule in the generator commands file stays reported."""
    path = GRAFANA_API_CLIENTS_GENERATOR_COMMANDS_PATH
    vulnerability = _detect_child_process_vulnerability(
        path,
        check_id="javascript.browser.security.eval-detected.eval-detected",
    )
    json_output = {"results": [vulnerability]}

    result = list(utils.parse_results(json_output))

    assert len(result) == 1


# Django controls its CI/test/development environment through dedicated settings
# modules (for example `settings_ci.py`). The upstream missing-throttle-config
# rule flags any `REST_FRAMEWORK` assignment without default throttles, including
# these non-production settings modules that are never served at runtime. Only
# that rule inside a non-production settings module is suppressed; production
# settings modules and every other rule stay reportable.
MISSING_THROTTLE_CONFIG_CHECK_ID = (
    "python.django.security.audit.django-rest-framework."
    "missing-throttle-config.missing-throttle-config"
)
MISSING_THROTTLE_CONFIG_LINES = "REST_FRAMEWORK = {"


def _missing_throttle_config_vulnerability(
    path: str | None,
    *,
    check_id: str = MISSING_THROTTLE_CONFIG_CHECK_ID,
    lines: str = MISSING_THROTTLE_CONFIG_LINES,
) -> dict[str, Any]:
    """Build a semgrep missing-throttle-config finding at the given path."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 232, "col": 1},
        "end": {"line": 232, "col": 1 + len(lines.encode("utf-8"))},
        "extra": {
            "message": (
                "Django REST framework configuration is missing default rate- "
                "limiting options. This could inadvertently allow resource "
                "starvation or Denial of Service (DoS) attacks. Add "
                "'DEFAULT_THROTTLE_CLASSES' and 'DEFAULT_THROTTLE_RATES' "
                "to add rate-limiting to your application."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["django"],
                "impact": "HIGH",
                "references": [],
            },
            "fix": "",
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


@pytest.mark.parametrize(
    "path",
    [
        "reporting_engine/ostorlab/settings_ci.py",
        "reporting_engine/ostorlab/settings_dev.py",
        "reporting_engine/ostorlab/settings_test.py",
        "project/settings_testing.py",
        "project/test_settings.py",
        "project/settings/ci.py",
        (
            "/code/ogle_reporting_engine_7fa89157baf0e75ba9147baf7c467eb719fba13d/"
            "reporting_engine/ostorlab/settings_ci.py"
        ),
    ],
)
def testIsNonProductionSettingsMissingThrottleConfig_whenCiTestSettings_returnsTrue(
    path: str,
) -> None:
    """CI, test and development settings modules are not production runtime."""
    vulnerability = _missing_throttle_config_vulnerability(path)

    assert (
        utils.is_non_production_settings_missing_throttle_config(vulnerability, path)
        is True
    )


@pytest.mark.parametrize(
    "path",
    [
        "reporting_engine/ostorlab/settings.py",
        "reporting_engine/ostorlab/settings_production.py",
        "reporting_engine/ostorlab/settings_prod.py",
        "reporting_engine/ostorlab/settings_base.py",
        "reporting_engine/ostorlab/settings_common.py",
        "src/settings.py",
        "src/configuration.py",
        "src/settings_city.py",
        "src/settings_ci.py.bak",
        "src/settings_ci/__init__.py",
        "tests/test_settings_ci.py",
        "/code/ogle_reporting_engine_abc123/reporting_engine/ostorlab/settings.py",
    ],
)
def testIsNonProductionSettingsMissingThrottleConfig_whenProductionOrOtherPath_returnsFalse(
    path: str,
) -> None:
    """Production settings modules and lookalike paths remain reportable."""
    vulnerability = _missing_throttle_config_vulnerability(path)

    assert (
        utils.is_non_production_settings_missing_throttle_config(vulnerability, path)
        is False
    )


def testIsNonProductionSettingsMissingThrottleConfig_whenOtherRule_returnsFalse() -> (
    None
):
    """Only the missing-throttle-config rule is suppressed."""
    path = "reporting_engine/ostorlab/settings_ci.py"
    vulnerability = _missing_throttle_config_vulnerability(
        path, check_id="python.django.security.audit.no-csrf-exempt.no-csrf-exempt"
    )

    assert (
        utils.is_non_production_settings_missing_throttle_config(vulnerability, path)
        is False
    )


def testIsNonProductionSettingsMissingThrottleConfig_whenPathMissing_returnsFalse() -> (
    None
):
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _missing_throttle_config_vulnerability(None)

    assert (
        utils.is_non_production_settings_missing_throttle_config(vulnerability, "")
        is False
    )


def testIsNonProductionSettingsMissingThrottleConfig_whenRuleMissing_returnsFalse() -> (
    None
):
    """A missing rule id is never suppressed."""
    path = "reporting_engine/ostorlab/settings_ci.py"
    vulnerability = _missing_throttle_config_vulnerability(path)
    del vulnerability["check_id"]

    assert (
        utils.is_non_production_settings_missing_throttle_config(vulnerability, path)
        is False
    )


def testParseResults_whenCiSettingsMissingThrottleConfig_suppressesFinding() -> None:
    """The ticket's CI settings finding is suppressed end to end."""
    path = "reporting_engine/ostorlab/settings_ci.py"
    json_output = {
        "results": [_missing_throttle_config_vulnerability(path)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenCiSettingsFileScan_suppressesFinding() -> None:
    """A file scan carries the settings path on the top-level json output."""
    json_output = {
        "path": "reporting_engine/ostorlab/settings_ci.py",
        "results": [_missing_throttle_config_vulnerability(None)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenProductionSettingsMissingThrottleConfig_keepsFinding() -> None:
    """The same rule in production settings remains reported."""
    path = "reporting_engine/ostorlab/settings_production.py"
    json_output = {
        "results": [_missing_throttle_config_vulnerability(path)],
    }

    result = list(utils.parse_results(json_output))

    assert len(result) == 1
    assert result[0].entry.title == "Missing Throttle Config"


def testParseResults_whenOtherRuleInCiSettings_keepsFinding() -> None:
    """Another rule in the CI settings module stays reported."""
    path = "reporting_engine/ostorlab/settings_ci.py"
    vulnerability = _missing_throttle_config_vulnerability(
        path, check_id="python.django.security.audit.no-csrf-exempt.no-csrf-exempt"
    )
    json_output = {"results": [vulnerability]}

    result = list(utils.parse_results(json_output))

    assert len(result) == 1


ITERATE_OVER_EMPTY_MAP_CHECK_ID = (
    "trailofbits.go.iterate-over-empty-map.iterate-over-empty-map"
)
ITERATE_OVER_EMPTY_MAP_LINES = (
    "settings := map[string]string{}\n"
    '\tflattenSetting(settings, "", tree)\n'
    "\tfor path := range settings {\n"
    "\t\tif isNodeLocal(path) {\n"
    "\t\t\tdelete(settings, path)\n"
    "\t\t}\n"
    "\t}"
)


def _iterate_over_empty_map_vulnerability(
    lines: str = ITERATE_OVER_EMPTY_MAP_LINES,
    *,
    map_variable: str | None = "settings",
    check_id: str = ITERATE_OVER_EMPTY_MAP_CHECK_ID,
) -> dict[str, Any]:
    """Build an iterate-over-empty-map finding for the given matched lines."""
    extra: dict[str, Any] = {
        "message": (
            "Iteration over a possibly empty map `settings`. This is likely a "
            "bug or redundant code"
        ),
        "lines": lines,
        "metadata": {
            "technology": ["--no-technology--"],
            "impact": "LOW",
            "references": [
                "https://blog.trailofbits.com/2019/11/07/attacking-go-vr-ttps/"
            ],
        },
        "severity": "WARNING",
    }
    if map_variable is not None:
        extra["metavars"] = {
            "$C": {
                "start": {"line": 47, "col": 2},
                "end": {"line": 47, "col": 2 + len(map_variable)},
                "abstract_content": map_variable,
            }
        }
    return {
        "check_id": check_id,
        "path": "mattermost/server/platform/shared/healthcheck/config_settings.go",
        "start": {"line": 47, "col": 2},
        "end": {"line": 53, "col": 3},
        "extra": extra,
    }


@pytest.mark.parametrize(
    "lines",
    [
        ITERATE_OVER_EMPTY_MAP_LINES,
        (
            "settings := make(map[string]string)\n"
            '\tflattenSetting(settings, "", tree)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\thelpers.Flatten(settings, "", tree)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tflattenSetting(\n\t\tsettings,\n\t\t"",\n\t\ttree,\n\t)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            "\tpopulate(&settings)\n"
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\twrap(flattenSetting(settings, "", tree))\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
    ],
)
def testIsHelperPopulatedGoMapIterateOverEmptyMap_whenHelperPopulatesMap_returnsTrue(
    lines: str,
) -> None:
    """A helper call receiving the map can populate it by reference."""
    vulnerability = _iterate_over_empty_map_vulnerability(lines)

    assert (
        utils.is_helper_populated_go_map_iterate_over_empty_map(vulnerability) is True
    )


def testIsHelperPopulatedGoMapIterateOverEmptyMap_whenMapNameDiffers_returnsTrue() -> (
    None
):
    """The captured map variable name drives the initialization and loop checks."""
    lines = (
        "values := map[string]string{}\n"
        '\tflattenSetting(values, "", tree)\n'
        "\tfor key := range values {\n"
        "\t}"
    )
    vulnerability = _iterate_over_empty_map_vulnerability(lines, map_variable="values")

    assert (
        utils.is_helper_populated_go_map_iterate_over_empty_map(vulnerability) is True
    )


@pytest.mark.parametrize(
    "lines",
    [
        (
            "settings := map[string]string{}\n"
            "\tfor path := range settings {\n"
            "\t\tif isNodeLocal(path) {\n"
            "\t\t\tdelete(settings, path)\n"
            "\t\t}\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            "other := map[string]string{}\n"
            '\tflattenSetting(other, "", tree)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            "\tfor path := range settings {\n"
            '\t\tflattenSetting(settings, "", tree)\n'
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tdefer flattenSetting(settings, "", tree)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tgo flattenSetting(settings, "", tree)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tdelete(settings, "key")\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            "\tcount := len(settings)\n"
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            "\tclear(settings)\n"
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            "\tprint(settings)\n"
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\t// flattenSetting(settings, "", tree)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tmsg := "flattenSetting(settings, \\"\\", tree)"\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tflattenSetting(settings, "", tree)\n'
            "\tsettings = map[string]string{}\n"
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tflattenSetting(settings, "", tree)\n'
            "\tsettings, err = loadSettings()\n"
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tflattenSetting(settings, "", tree)\n'
            '\tsettings, ok := m["settings"]\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := map[string]string{}\n"
            '\tflattenSetting(settings, "", tree)\n'
            "\tother, settings := loadSettings()\n"
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            'settings := map[string]string{"key": "value"}\n'
            '\tflattenSetting(settings, "", tree)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
        (
            "settings := make(map[string]string, 10)\n"
            '\tflattenSetting(settings, "", tree)\n'
            "\tfor path := range settings {\n"
            "\t}"
        ),
    ],
)
def testIsHelperPopulatedGoMapIterateOverEmptyMap_whenNotHelperPopulated_returnsFalse(
    lines: str,
) -> None:
    """Empty loops, unrelated calls, modifiers and builtins stay reportable."""
    vulnerability = _iterate_over_empty_map_vulnerability(lines)

    assert (
        utils.is_helper_populated_go_map_iterate_over_empty_map(vulnerability) is False
    )


def testIsHelperPopulatedGoMapIterateOverEmptyMap_whenOtherRule_returnsFalse() -> None:
    """Only the iterate-over-empty-map rule is suppressed."""
    vulnerability = _iterate_over_empty_map_vulnerability(
        check_id="trailofbits.go.integer-overflow.integer-overflow"
    )

    assert (
        utils.is_helper_populated_go_map_iterate_over_empty_map(vulnerability) is False
    )


def testIsHelperPopulatedGoMapIterateOverEmptyMap_whenMapMetavarMissing_returnsFalse() -> (
    None
):
    """A finding without the captured map variable is never suppressed."""
    vulnerability = _iterate_over_empty_map_vulnerability(map_variable=None)

    assert (
        utils.is_helper_populated_go_map_iterate_over_empty_map(vulnerability) is False
    )


def testIsHelperPopulatedGoMapIterateOverEmptyMap_whenMapMetavarMismatch_returnsFalse() -> (
    None
):
    """The captured map variable must match the initialized and iterated map."""
    vulnerability = _iterate_over_empty_map_vulnerability(map_variable="other")

    assert (
        utils.is_helper_populated_go_map_iterate_over_empty_map(vulnerability) is False
    )


def testIsHelperPopulatedGoMapIterateOverEmptyMap_whenExtraMissing_returnsFalse() -> (
    None
):
    """A finding without extra metadata is never suppressed."""
    vulnerability = _iterate_over_empty_map_vulnerability()
    vulnerability.pop("extra")

    assert (
        utils.is_helper_populated_go_map_iterate_over_empty_map(vulnerability) is False
    )


def testIsHelperPopulatedGoMapIterateOverEmptyMap_whenLinesMissing_returnsFalse() -> (
    None
):
    """A finding without matched lines is never suppressed."""
    vulnerability = _iterate_over_empty_map_vulnerability()
    vulnerability["extra"].pop("lines")

    assert (
        utils.is_helper_populated_go_map_iterate_over_empty_map(vulnerability) is False
    )


def testParseResults_whenHelperPopulatesGoMap_suppressesFinding() -> None:
    """The ticket's helper-populated Go map finding is not reported."""
    json_output = {
        "path": "mattermost/server/platform/shared/healthcheck/config_settings.go",
        "results": [_iterate_over_empty_map_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenGoMapStaysEmpty_keepsFinding() -> None:
    """A genuinely unpopulated empty map iteration is still reported."""
    lines = "settings := map[string]string{}\n\tfor path := range settings {\n\t}"
    json_output = {
        "path": "mattermost/server/platform/shared/healthcheck/config_settings.go",
        "results": [_iterate_over_empty_map_vulnerability(lines)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Iterate Over Empty Map"


DIRECT_USE_OF_HTTPRESPONSE_CHECK_ID = (
    "python.django.security.audit.xss.direct-use-of-httpresponse."
    "direct-use-of-httpresponse"
)
DIRECT_USE_OF_HTTPRESPONSE_LINES = (
    '                    HttpResponseBadRequest(f"Missing file in request: {exc}")'
)


def _direct_use_of_httpresponse_vulnerability(
    lines: str = DIRECT_USE_OF_HTTPRESPONSE_LINES,
    *,
    check_id: str = DIRECT_USE_OF_HTTPRESPONSE_CHECK_ID,
    path: str = "reporting_engine/apis/views.py",
) -> dict[str, Any]:
    """Build a direct-use-of-httpresponse finding for the given matched line."""
    source = lines.strip()
    start_col = len(lines) - len(lines.lstrip()) + 1
    return {
        "check_id": check_id,
        "start": {"line": 213, "col": start_col},
        "end": {"line": 213, "col": start_col + len(source.encode("utf-8"))},
        "path": path,
        "extra": {
            "message": (
                "Detected data rendered directly to the end user via 'HttpResponse' "
                "or a similar object. This bypasses Django's built-in cross-site "
                "scripting (XSS) defenses and could result in an XSS vulnerability. "
                "Use Django's template engine to safely render HTML."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["django"],
                "impact": "MEDIUM",
                "references": [
                    "https://docs.djangoproject.com/en/3.1/topics/http/shortcuts/#render"
                ],
            },
            "severity": "WARNING",
        },
    }


def testIsExceptionMessageDirectUseHttpresponse_whenTicketSnippet_returnsTrue() -> None:
    """A 400 response interpolating only a caught exception is suppressed."""
    vulnerability = _direct_use_of_httpresponse_vulnerability()

    assert utils.is_exception_message_direct_use_httpresponse(vulnerability) is True


@pytest.mark.parametrize(
    "lines",
    [
        DIRECT_USE_OF_HTTPRESPONSE_LINES,
        'HttpResponseBadRequest(f"Missing file in request: {exc}")',
        '    HttpResponseBadRequest(f"Missing file in request: {exc}")',
        'HttpResponseBadRequest(f"Invalid request: {error}")',
        'HttpResponseBadRequest(f"Processing failed: {e}")',
        'HttpResponseBadRequest(f"Processing failed: {ex}")',
        'HttpResponseBadRequest(f"Processing failed: {err}")',
        'HttpResponseBadRequest(f"Processing failed: {exception}")',
        'HttpResponseBadRequest(f"Processing failed: {Exc}")',
        'HttpResponseBadRequest(f"Processing failed: {ERROR}")',
        'django.http.HttpResponseBadRequest(f"Missing file in request: {exc}")',
        'HttpResponseBadRequest(f"Missing file {exc} in request")',
        'HttpResponseBadRequest(f"Failed: {exc}")',
    ],
)
def testIsExceptionMessageDirectUseHttpresponse_whenExceptionMessage_returnsTrue(
    lines: str,
) -> None:
    """Literal error text with only a bare exception variable is suppressed."""
    vulnerability = _direct_use_of_httpresponse_vulnerability(lines)

    assert utils.is_exception_message_direct_use_httpresponse(vulnerability) is True


def testIsExceptionMessageDirectUseHttpresponse_whenBareCheckId_returnsTrue() -> None:
    """Local opengrep emits the bare rule id without the registry prefix."""
    vulnerability = _direct_use_of_httpresponse_vulnerability(
        check_id="direct-use-of-httpresponse"
    )

    assert utils.is_exception_message_direct_use_httpresponse(vulnerability) is True


@pytest.mark.parametrize(
    "lines",
    [
        'HttpResponseBadRequest(f"Invalid input: {user_input}")',
        r"""HttpResponseBadRequest(f"Invalid input: {request.POST["file"]}")""",
        "HttpResponseBadRequest(user_input)",
        'HttpResponseBadRequest(f"{exc}")',
        'HttpResponseBadRequest(f"Failed: {exc.args[0]}")',
        'HttpResponseBadRequest(f"Failed: {exc!r}")',
        'HttpResponseBadRequest(f"Failed: {exc!s}")',
        'HttpResponseBadRequest(f"Failed: {exc:>10}")',
        'HttpResponseBadRequest(f"Failed: {exc}", content_type="text/html")',
        'HttpResponseBadRequest(f"Failed: {exc}", "extra")',
        'HttpResponse(f"Failed: {exc}")',
        'HttpResponseNotFound(f"Failed: {exc}")',
        'HttpResponseNotAllowed(f"Failed: {exc}")',
        'HttpResponseBadRequest(f"Failed: {exc} {user_input}")',
        'HttpResponseBadRequest(f"Failed: {user_input} {exc}")',
        'HttpResponseBadRequest(f"Failed: {exc}"',
        'error = HttpResponseBadRequest(f"Failed: {exc}")',
    ],
)
def testIsExceptionMessageDirectUseHttpresponse_whenUnsafeShape_returnsFalse(
    lines: str,
) -> None:
    """User data, non-literal shapes and other response classes stay reported."""
    vulnerability = _direct_use_of_httpresponse_vulnerability(lines)

    assert utils.is_exception_message_direct_use_httpresponse(vulnerability) is False


def testIsExceptionMessageDirectUseHttpresponse_whenOtherRule_returnsFalse() -> None:
    """Only the direct-use-of-httpresponse rule is suppressed."""
    vulnerability = _direct_use_of_httpresponse_vulnerability(
        check_id="python.django.security.audit.xss.direct-use-of-jinja2.direct-use-of-jinja2"
    )

    assert utils.is_exception_message_direct_use_httpresponse(vulnerability) is False


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(lambda v: v.pop("extra"), id="missing-extra"),
        pytest.param(lambda v: v["extra"].pop("lines"), id="missing-lines"),
        pytest.param(lambda v: v["extra"].__setitem__("lines", None), id="null-lines"),
        pytest.param(lambda v: v.pop("start"), id="missing-start"),
        pytest.param(lambda v: v.pop("end"), id="missing-end"),
    ],
)
def testIsExceptionMessageDirectUseHttpresponse_whenMetadataMissing_returnsFalse(
    mutation: Any,
) -> None:
    """Missing match metadata cannot establish the exception-message shape."""
    vulnerability = _direct_use_of_httpresponse_vulnerability()
    mutation(vulnerability)

    assert utils.is_exception_message_direct_use_httpresponse(vulnerability) is False


@pytest.mark.parametrize(
    "exception",
    [SyntaxError, ValueError, RecursionError, MemoryError],
)
def testIsExceptionMessageDirectUseHttpresponse_whenAstParseRaises_returnsFalse(
    exception: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any source-parsing failure declines suppression instead of aborting."""

    def raising_parse(*args: Any, **kwargs: Any) -> Any:
        raise exception("unparseable source")

    vulnerability = _direct_use_of_httpresponse_vulnerability()
    monkeypatch.setattr(ast, "parse", raising_parse)

    assert utils.is_exception_message_direct_use_httpresponse(vulnerability) is False


def testParseResults_whenExceptionMessageDirectUseHttpresponse_suppressesFinding() -> (
    None
):
    """The ticket's error-page exception interpolation is not reported."""
    json_output = {
        "path": "reporting_engine/apis/views.py",
        "results": [_direct_use_of_httpresponse_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "lines",
    [
        'HttpResponseBadRequest(f"Invalid input: {user_input}")',
        'HttpResponse(f"Failed: {exc}")',
    ],
)
def testParseResults_whenDirectUseHttpresponseUnsafeShape_keepsFinding(
    lines: str,
) -> None:
    """A response interpolating user data or using another class is reported."""
    json_output = {
        "path": "reporting_engine/apis/views.py",
        "results": [_direct_use_of_httpresponse_vulnerability(lines)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Direct Use Of Httpresponse"


LEN_ALL_COUNT_CHECK_ID = (
    "python.sqlalchemy.performance.performance-improvements.len-all-count"
)
LEN_ALL_COUNT_LINES = "            len(ticket.checklists.all())"


def _len_all_count_vulnerability(
    lines: str = LEN_ALL_COUNT_LINES,
    *,
    check_id: str | None = LEN_ALL_COUNT_CHECK_ID,
) -> dict[str, Any]:
    """Build a len-all-count finding for the given source line."""
    vulnerability: dict[str, Any] = {
        "start": {"line": 721, "col": 13},
        "end": {"line": 721, "col": len(lines.encode("utf-8")) + 1},
        "path": "reporting_engine/remediation/mcp_toolset/serializers.py",
        "extra": {
            "message": (
                "Using QUERY.count() instead of len(QUERY.all()) sends less data "
                "to the client since the SQLAlchemy method is performed server-side."
            ),
            "lines": lines,
            "metadata": {
                "category": "performance",
                "technology": ["sqlalchemy"],
                "references": [],
            },
            "severity": "WARNING",
        },
    }
    if check_id is not None:
        vulnerability["check_id"] = check_id
    return vulnerability


@pytest.mark.parametrize(
    ("lines", "check_id"),
    [
        (LEN_ALL_COUNT_LINES, LEN_ALL_COUNT_CHECK_ID),
        ("        blocks_count = len(window.blocks.all())", "len-all-count"),
        ("len(persons.all())", LEN_ALL_COUNT_CHECK_ID),
    ],
)
def testIsLenAllCountPerformanceLint_whenLenAllCount_returnsTrue(
    lines: str, check_id: str
) -> None:
    """The upstream rule is a query-efficiency lint with no security impact."""
    vulnerability = _len_all_count_vulnerability(lines, check_id=check_id)

    assert utils.is_len_all_count_performance_lint(vulnerability) is True


@pytest.mark.parametrize(
    "check_id",
    [
        "python.sqlalchemy.performance.performance-improvements.batch-import",
        "python.sqlalchemy.performance.performance-improvements.len-all-count-extra",
        "python.django.security.audit.custom-expression-as-sql.custom-expression-as-sql",
    ],
)
def testIsLenAllCountPerformanceLint_whenOtherRule_returnsFalse(check_id: str) -> None:
    """Other rules, including siblings in the same rule file, stay reported."""
    vulnerability = _len_all_count_vulnerability(check_id=check_id)

    assert utils.is_len_all_count_performance_lint(vulnerability) is False


@pytest.mark.parametrize("check_id", [None, ""])
def testIsLenAllCountPerformanceLint_whenCheckIdMissing_returnsFalse(
    check_id: str | None,
) -> None:
    """A finding without a check id is never suppressed."""
    vulnerability = _len_all_count_vulnerability(check_id=check_id)

    assert utils.is_len_all_count_performance_lint(vulnerability) is False


@pytest.mark.parametrize(
    "lines",
    [
        LEN_ALL_COUNT_LINES,
        "        blocks_count = len(window.blocks.all())",
    ],
)
def testParseResults_whenLenAllCount_suppressesFinding(lines: str) -> None:
    """Neither ticket finding shape is emitted as a security vulnerability."""
    json_output = {"results": [_len_all_count_vulnerability(lines)]}

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenSiblingPerformanceRule_keepsFinding() -> None:
    """The unrelated batch-import rule in the same YAML file stays reported."""
    json_output = {
        "results": [
            _len_all_count_vulnerability(
                "for song in songs:\n    db.session.add(song)",
                check_id=(
                    "python.sqlalchemy.performance.performance-improvements.batch-import"
                ),
            )
        ],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Batch Import"


UNVERIFIED_SSL_CONTEXT_CHECK_ID = (
    "python.lang.security.unverified-ssl-context.unverified-ssl-context"
)
UNVERIFIED_SSL_CONTEXT_LINES = "    ssl._create_unverified_context()"


def _unverified_ssl_context_vulnerability(
    path: str | None,
    *,
    check_id: str = UNVERIFIED_SSL_CONTEXT_CHECK_ID,
    lines: str = UNVERIFIED_SSL_CONTEXT_LINES,
) -> dict[str, Any]:
    """Build an unverified-ssl-context finding for the given path."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 53, "col": 5},
        "end": {"line": 53, "col": 37},
        "extra": {
            "message": (
                "Unverified SSL context detected. This will permit insecure "
                "connections without verifying SSL certificates. Use "
                "'ssl.create_default_context' instead."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["python"],
                "impact": "MEDIUM",
                "references": [
                    "https://docs.python.org/3/library/ssl.html#ssl-security",
                    (
                        "https://docs.python.org/3/library/http.client.html"
                        "#http.client.HTTPSConnection"
                    ),
                ],
            },
            "fix": "ssl.create_default_context()",
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


def testIsExampleOrTestScriptUnverifiedSslContext_whenExamplesTestScript_returnsTrue() -> (
    None
):
    """The reported example/test script is not production runtime code."""
    path = "infra/bus/examples/test.py"
    vulnerability = _unverified_ssl_context_vulnerability(path)

    assert (
        utils.is_example_or_test_script_unverified_ssl_context(vulnerability, path)
        is True
    )


@pytest.mark.parametrize(
    "path",
    [
        "infra/bus/examples/test.py",
        "/code/ogle_reporting_engine_abc123/infra/bus/examples/test.py",
        "examples/verify_ssl.py",
        "example/verify_ssl.py",
        "tests/test_ssl.py",
        "test/verify_ssl.py",
        "infra/bus/test_ssl.py",
        "infra/bus/ssl_test.py",
        "infra/bus/test.py",
        "infra/bus/example.py",
        "infra/bus/tests.py",
        "infra/bus/examples.py",
        "infra/bus/example_ssl.py",
        "infra/bus/ssl_example.py",
    ],
)
def testIsExampleOrTestScriptUnverifiedSslContext_whenExampleOrTestPath_returnsTrue(
    path: str,
) -> None:
    """Python example and test scripts are suppressed for this rule."""
    vulnerability = _unverified_ssl_context_vulnerability(path)

    assert (
        utils.is_example_or_test_script_unverified_ssl_context(vulnerability, path)
        is True
    )


@pytest.mark.parametrize(
    "path",
    [
        "reporting_engine/ssl/client.py",
        "infra/bus/client.py",
        "infra/bus/examples_old/client.py",
        "infra/bus/testing/client.py",
        "infra/bus/testdata/client.py",
        "infra/bus/contest.py",
        "infra/bus/latest.py",
        "infra/bus/attest.py",
        "infra/bus/examplesomething.py",
        "infra/bus/test_helper_lib/verify.py",
    ],
)
def testIsExampleOrTestScriptUnverifiedSslContext_whenProductionPath_returnsFalse(
    path: str,
) -> None:
    """Production paths remain reportable."""
    vulnerability = _unverified_ssl_context_vulnerability(path)

    assert (
        utils.is_example_or_test_script_unverified_ssl_context(vulnerability, path)
        is False
    )


def testIsExampleOrTestScriptUnverifiedSslContext_whenOtherRule_returnsFalse() -> None:
    """Only unverified-ssl-context is suppressed inside an example/test path."""
    path = "infra/bus/examples/test.py"
    vulnerability = _unverified_ssl_context_vulnerability(
        path,
        check_id="python.lang.security.audit.eval.eval",
    )

    assert (
        utils.is_example_or_test_script_unverified_ssl_context(vulnerability, path)
        is False
    )


def testIsExampleOrTestScriptUnverifiedSslContext_whenPathMissing_returnsFalse() -> (
    None
):
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _unverified_ssl_context_vulnerability("infra/bus/examples/test.py")

    assert (
        utils.is_example_or_test_script_unverified_ssl_context(vulnerability, "")
        is False
    )


def testIsExampleOrTestScriptUnverifiedSslContext_whenRuleMissing_returnsFalse() -> (
    None
):
    """A missing rule id is never suppressed."""
    path = "infra/bus/examples/test.py"
    vulnerability = _unverified_ssl_context_vulnerability(path)
    del vulnerability["check_id"]

    assert (
        utils.is_example_or_test_script_unverified_ssl_context(vulnerability, path)
        is False
    )


def testIsExampleOrTestScriptUnverifiedSslContext_whenDefaultContextAssignment_returnsTrue() -> (
    None
):
    """The rule's assignment pattern in an example script is also suppressed."""
    path = "infra/bus/examples/test.py"
    vulnerability = _unverified_ssl_context_vulnerability(
        path,
        lines=(
            "    ssl._create_default_https_context = ssl._create_unverified_context"
        ),
    )

    assert (
        utils.is_example_or_test_script_unverified_ssl_context(vulnerability, path)
        is True
    )


def testParseResults_whenUnverifiedSslContextInExampleScript_suppressesFinding() -> (
    None
):
    """The reported example/test script finding is suppressed end to end."""
    path = "infra/bus/examples/test.py"
    json_output = {
        "results": [_unverified_ssl_context_vulnerability(path)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenUnverifiedSslContextFileScanExampleScript_suppressesFinding() -> (
    None
):
    """A file scan carries the example script path on the top-level output."""
    path = "infra/bus/examples/test.py"
    json_output = {
        "path": path,
        "results": [_unverified_ssl_context_vulnerability(None)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenUnverifiedSslContextInProductionFile_keepsFinding() -> None:
    """The same rule in production code stays reported."""
    path = "reporting_engine/ssl/client.py"
    json_output = {
        "results": [_unverified_ssl_context_vulnerability(path)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Unverified Ssl Context"


def testParseResults_whenOtherRuleInExampleScript_keepsFinding() -> None:
    """Another rule in an example/test script stays reported."""
    path = "infra/bus/examples/test.py"
    vulnerability = _unverified_ssl_context_vulnerability(
        path,
        check_id="python.lang.security.audit.eval.eval",
    )
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Eval"


DETECTED_PRIVATE_KEY_CHECK_ID = (
    "generic.secrets.security.detected-private-key.detected-private-key"
)
DETECTED_PRIVATE_KEY_LINES = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEpAIBAAKCAQEAr7e/CAL0y6CW8IfOS4TDWfeBjZT5csC7Shb3c43WPX9wSR5T"
)


def _detected_private_key_vulnerability(
    path: str | None,
    *,
    check_id: str = DETECTED_PRIVATE_KEY_CHECK_ID,
    lines: str = DETECTED_PRIVATE_KEY_LINES,
) -> dict[str, Any]:
    """Build a detected-private-key finding for the given path."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 1, "col": 1},
        "end": {"line": 2, "col": 34},
        "extra": {
            "message": (
                "Private Key detected. This is a sensitive credential and should "
                "not be hardcoded here. Instead, store this in a separate, "
                "private file."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["secrets"],
                "impact": "MEDIUM",
                "references": [
                    "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures"
                ],
            },
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


def testIsExampleDirectoryDetectedPrivateKey_whenExamplesTlsKey_returnsTrue() -> None:
    """The reported example TLS key is a throwaway local credential."""
    path = "infra/bus/examples/tls.key"
    vulnerability = _detected_private_key_vulnerability(path)

    assert utils.is_example_directory_detected_private_key(vulnerability, path) is True


@pytest.mark.parametrize(
    "path",
    [
        "infra/bus/examples/tls.key",
        "/code/ogle_reporting_engine_abc123/infra/bus/examples/tls.key",
        "examples/tls.key",
        "example/tls.key",
        "infra/bus/examples/tls.pem",
        "examples/client.p12",
        "example/cert.pfx",
        "infra/bus/examples/keystore.jks",
        "infra/bus/examples/TLS.PEM",
        "examples/sample_private_key",
        "examples/fake-tls-key.txt",
    ],
)
def testIsExampleDirectoryDetectedPrivateKey_whenExampleKeyMaterial_returnsTrue(
    path: str,
) -> None:
    """Key-material files in example directories are suppressed for this rule."""
    vulnerability = _detected_private_key_vulnerability(path)

    assert utils.is_example_directory_detected_private_key(vulnerability, path) is True


@pytest.mark.parametrize(
    "path",
    [
        "infra/bus/examples/deploy.values.yaml",
        "docs/examples/settings.json",
        "examples/configure.py",
        "example/notes.md",
        "examples/README.txt",
        "examples/example_config.yaml",
        "examples/sample_config.json",
    ],
)
def testIsExampleDirectoryDetectedPrivateKey_whenExampleConfigOrScript_returnsFalse(
    path: str,
) -> None:
    """Example config and script files that embed a PEM block stay reportable."""
    vulnerability = _detected_private_key_vulnerability(path)

    assert utils.is_example_directory_detected_private_key(vulnerability, path) is False


@pytest.mark.parametrize(
    "path",
    [
        "infra/bus/tls.key",
        "reporting_engine/tls.key",
        "infra/bus/examples_old/tls.key",
        "infra/bus/myexamples/tls.key",
        "infra/bus/examples.py",
        "infra/bus/example.key",
    ],
)
def testIsExampleDirectoryDetectedPrivateKey_whenProductionPath_returnsFalse(
    path: str,
) -> None:
    """Production paths and lookalike names remain reportable."""
    vulnerability = _detected_private_key_vulnerability(path)

    assert utils.is_example_directory_detected_private_key(vulnerability, path) is False


@pytest.mark.parametrize(
    "check_id",
    [
        "detected-private-key",
        DETECTED_PRIVATE_KEY_CHECK_ID,
    ],
)
def testIsExampleDirectoryDetectedPrivateKey_whenBareOrRegistryCheckId_returnsTrue(
    check_id: str,
) -> None:
    """Both the local bare id and the registry id end in detected-private-key."""
    path = "infra/bus/examples/tls.key"
    vulnerability = _detected_private_key_vulnerability(path, check_id=check_id)

    assert utils.is_example_directory_detected_private_key(vulnerability, path) is True


def testIsExampleDirectoryDetectedPrivateKey_whenOtherRule_returnsFalse() -> None:
    """Only detected-private-key is suppressed inside an example directory."""
    path = "infra/bus/examples/tls.key"
    vulnerability = _detected_private_key_vulnerability(
        path,
        check_id="generic.secrets.security.detected-google-api-key.detected-google-api-key",
    )

    assert utils.is_example_directory_detected_private_key(vulnerability, path) is False


def testIsExampleDirectoryDetectedPrivateKey_whenPathMissing_returnsFalse() -> None:
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _detected_private_key_vulnerability("infra/bus/examples/tls.key")

    assert utils.is_example_directory_detected_private_key(vulnerability, "") is False


def testIsExampleDirectoryDetectedPrivateKey_whenRuleMissing_returnsFalse() -> None:
    """A missing rule id is never suppressed."""
    path = "infra/bus/examples/tls.key"
    vulnerability = _detected_private_key_vulnerability(path)
    del vulnerability["check_id"]

    assert utils.is_example_directory_detected_private_key(vulnerability, path) is False


def testParseResults_whenDetectedPrivateKeyInExampleDirectory_suppressesFinding() -> (
    None
):
    """The reported example TLS key finding is suppressed end to end."""
    path = "infra/bus/examples/tls.key"
    json_output = {
        "results": [_detected_private_key_vulnerability(path)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenDetectedPrivateKeyFileScanExampleDirectory_suppressesFinding() -> (
    None
):
    """A file scan carries the example key path on the top-level output."""
    path = "infra/bus/examples/tls.key"
    json_output = {
        "path": path,
        "results": [_detected_private_key_vulnerability(None)],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "path",
    [
        "docs/examples/settings.json",
        "examples/deploy.values.yaml",
        "examples/configure.py",
    ],
)
def testParseResults_whenDetectedPrivateKeyInExampleConfig_keepsFinding(
    path: str,
) -> None:
    """A config or script in an example directory that embeds a PEM stays reported."""
    json_output = {
        "results": [_detected_private_key_vulnerability(path)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Detected Private Key"


def testParseResults_whenDetectedPrivateKeyInProductionFile_keepsFinding() -> None:
    """The same rule in production code stays reported."""
    path = "infra/bus/tls.key"
    json_output = {
        "results": [_detected_private_key_vulnerability(path)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Detected Private Key"


def testParseResults_whenOtherRuleInExampleDirectory_keepsFinding() -> None:
    """Another rule in an example directory stays reported."""
    path = "infra/bus/examples/tls.key"
    vulnerability = _detected_private_key_vulnerability(
        path,
        check_id="generic.secrets.security.detected-google-api-key.detected-google-api-key",
    )
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Detected Google Api Key"


NO_NEW_PRIVILEGES_CHECK_ID = (
    "yaml.docker-compose.security.no-new-privileges.no-new-privileges"
)
NO_NEW_PRIVILEGES_LINES = "  consul:"


def _no_new_privileges_vulnerability(
    path: str | None,
    *,
    check_id: str = NO_NEW_PRIVILEGES_CHECK_ID,
    lines: str = NO_NEW_PRIVILEGES_LINES,
    service: str = "consul",
) -> dict[str, Any]:
    """Build a no-new-privileges finding for the given path."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 24, "col": 3},
        "end": {"line": 24, "col": 9},
        "extra": {
            "message": (
                f"Service '{service}' allows for privilege escalation via "
                "setuid or setgid binaries. Add 'no-new-privileges:true' in "
                "'security_opt' to prevent this."
            ),
            "lines": lines,
            "metavars": {"$SERVICE": {"abstract_content": service}},
            "metadata": {
                "technology": ["docker-compose"],
                "impact": "HIGH",
                "references": [
                    "https://raesene.github.io/blog/2019/06/01/docker-capabilities-and-no-new-privs/"
                ],
            },
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


def testIsExampleDirectoryNoNewPrivileges_whenReportedExampleFixture_returnsTrue() -> (
    None
):
    """The reported rabbitmq-cluster-example compose fixture is an example."""
    path = "infra/rabbitmq-cluster-example/docker-compose.yaml"
    vulnerability = _no_new_privileges_vulnerability(path)

    assert utils.is_example_directory_no_new_privileges(vulnerability, path) is True


@pytest.mark.parametrize(
    "path",
    [
        "infra/rabbitmq-cluster-example/docker-compose.yaml",
        "/code/ogle_reporting_engine_abc123/infra/rabbitmq-cluster-example/docker-compose.yaml",
        "examples/docker-compose.yaml",
        "example/docker-compose.yaml",
        "infra/bus/examples/docker-compose.yaml",
        "docker-compose-example/docker-compose.yaml",
        "infra/rabbitmq_example/docker-compose.yaml",
        "infra/rabbitmq-cluster-examples/compose.yaml",
    ],
)
def testIsExampleDirectoryNoNewPrivileges_whenExampleDirectory_returnsTrue(
    path: str,
) -> None:
    """Example and example-fixture compose directories are suppressed."""
    vulnerability = _no_new_privileges_vulnerability(path)

    assert utils.is_example_directory_no_new_privileges(vulnerability, path) is True


@pytest.mark.parametrize(
    "path",
    [
        "infra/docker/dockerfiles/docker-compose.swarm.dev.yml",
        "infra/docker/dockerfiles/docker-compose.swarm.test.yml",
        "infra/rabbitmq-cluster/docker-compose.yaml",
        "docker-compose.yaml",
        "infra/rabbitmq-cluster-example-old/docker-compose.yaml",
        "infra/rabbitmq-examples_old/docker-compose.yaml",
        "infra/myexamples/docker-compose.yaml",
        "infra/example-data/docker-compose.yaml",
        "infra/notexample/docker-compose.yaml",
        "infra/sample/docker-compose.yaml",
        "infra/rabbitmq-cluster-example.yaml",
    ],
)
def testIsExampleDirectoryNoNewPrivileges_whenProductionOrLookalikePath_returnsFalse(
    path: str,
) -> None:
    """Production deployments and lookalike directory names remain reportable."""
    vulnerability = _no_new_privileges_vulnerability(path)

    assert utils.is_example_directory_no_new_privileges(vulnerability, path) is False


@pytest.mark.parametrize(
    "check_id",
    [
        "no-new-privileges",
        NO_NEW_PRIVILEGES_CHECK_ID,
    ],
)
def testIsExampleDirectoryNoNewPrivileges_whenBareOrRegistryCheckId_returnsTrue(
    check_id: str,
) -> None:
    """Both the local bare id and the registry id end in no-new-privileges."""
    path = "infra/rabbitmq-cluster-example/docker-compose.yaml"
    vulnerability = _no_new_privileges_vulnerability(path, check_id=check_id)

    assert utils.is_example_directory_no_new_privileges(vulnerability, path) is True


def testIsExampleDirectoryNoNewPrivileges_whenOtherRule_returnsFalse() -> None:
    """Only no-new-privileges is suppressed inside an example directory."""
    path = "infra/rabbitmq-cluster-example/docker-compose.yaml"
    vulnerability = _no_new_privileges_vulnerability(
        path,
        check_id=(
            "yaml.docker-compose.security.writable-filesystem-service."
            "writable-filesystem-service"
        ),
    )

    assert utils.is_example_directory_no_new_privileges(vulnerability, path) is False


def testIsExampleDirectoryNoNewPrivileges_whenPathMissing_returnsFalse() -> None:
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _no_new_privileges_vulnerability(
        "infra/rabbitmq-cluster-example/docker-compose.yaml"
    )

    assert utils.is_example_directory_no_new_privileges(vulnerability, "") is False


def testIsExampleDirectoryNoNewPrivileges_whenRuleMissing_returnsFalse() -> None:
    """A missing rule id is never suppressed."""
    path = "infra/rabbitmq-cluster-example/docker-compose.yaml"
    vulnerability = _no_new_privileges_vulnerability(path)
    del vulnerability["check_id"]

    assert utils.is_example_directory_no_new_privileges(vulnerability, path) is False


def testParseResults_whenNoNewPrivilegesInExampleFixture_suppressesFinding() -> None:
    """The reported example compose fixture finding is suppressed end to end."""
    path = "infra/rabbitmq-cluster-example/docker-compose.yaml"
    json_output = {
        "results": [
            _no_new_privileges_vulnerability(path),
            _no_new_privileges_vulnerability(path, lines="  rabbit:", service="rabbit"),
        ],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenNoNewPrivilegesFileScanExampleFixture_suppressesFinding() -> (
    None
):
    """A file scan carries the example compose path on the top-level output."""
    path = "infra/rabbitmq-cluster-example/docker-compose.yaml"
    json_output = {
        "path": path,
        "results": [_no_new_privileges_vulnerability(None)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenNoNewPrivilegesInProductionCompose_keepsFinding() -> None:
    """The same rule in a production compose deployment stays reported."""
    path = "infra/rabbitmq-cluster/docker-compose.yaml"
    json_output = {"results": [_no_new_privileges_vulnerability(path)]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "No New Privileges"


def testParseResults_whenOtherComposeRuleInExampleDirectory_keepsFinding() -> None:
    """Another docker-compose rule in an example directory stays reported."""
    path = "infra/rabbitmq-cluster-example/docker-compose.yaml"
    vulnerability = _no_new_privileges_vulnerability(
        path,
        check_id="yaml.docker-compose.security.docker-socket.docker-socket",
    )
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Docker Socket"


RUN_SHELL_INJECTION_CHECK_ID = (
    "yaml.github-actions.security.run-shell-injection.run-shell-injection"
)
RUN_SHELL_INJECTION_BASE_REF_LINES = (
    "        run: |\n"
    '          node scripts/check-i18n.mjs $(git diff --name-only "origin/'
    '${{ github.base_ref }}...HEAD")'
)
RUN_SHELL_INJECTION_BASE_REF_SHELL = (
    "\n"
    "          node scripts/check-i18n.mjs $(git diff --name-only "
    '"origin/${{ github.base_ref }}...HEAD")\n'
    "\n"
)


def _run_shell_injection_vulnerability(
    path: str | None = ".github/workflows/i18n.yml",
    *,
    check_id: str = RUN_SHELL_INJECTION_CHECK_ID,
    shell: str = RUN_SHELL_INJECTION_BASE_REF_SHELL,
) -> dict[str, Any]:
    """Build a run-shell-injection finding with the matched run script."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 23, "col": 9},
        "end": {"line": 25, "col": 2},
        "extra": {
            "message": (
                "Using variable interpolation `${{...}}` with `github` context "
                "data in a `run:` step could allow an attacker to inject their "
                "own code into the runner."
            ),
            "lines": RUN_SHELL_INJECTION_BASE_REF_LINES,
            "metavars": {"$SHELL": {"abstract_content": shell}},
            "metadata": {
                "technology": ["github-actions"],
                "impact": "HIGH",
                "references": [],
            },
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


def testIsMaintainerControlledContextRunShellInjection_whenOnlyBaseRef_returnsTrue() -> (
    None
):
    """The reported i18n workflow finding interpolates only github.base_ref."""
    vulnerability = _run_shell_injection_vulnerability()

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is True
    )


def testIsMaintainerControlledContextRunShellInjection_whenRepeatedBaseRef_returnsTrue() -> (
    None
):
    """Several base_ref interpolations in the same run step are all safe."""
    shell = 'echo "${{ github.base_ref }}" "${{ github.base_ref }}"\n'
    vulnerability = _run_shell_injection_vulnerability(shell=shell)

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is True
    )


def testIsMaintainerControlledContextRunShellInjection_whenExpressionWithoutSpaces_returnsTrue() -> (
    None
):
    """Whitespace inside the GitHub expression delimiters is optional."""
    shell = 'echo "origin/${{github.base_ref}}...HEAD"\n'
    vulnerability = _run_shell_injection_vulnerability(shell=shell)

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is True
    )


@pytest.mark.parametrize(
    "check_id",
    ["run-shell-injection", RUN_SHELL_INJECTION_CHECK_ID],
)
def testIsMaintainerControlledContextRunShellInjection_whenBareOrRegistryCheckId_returnsTrue(
    check_id: str,
) -> None:
    """Both the local bare id and the registry id end in run-shell-injection."""
    vulnerability = _run_shell_injection_vulnerability(check_id=check_id)

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is True
    )


@pytest.mark.parametrize(
    "shell",
    [
        (
            "\n          node scripts/check-i18n.mjs $(git diff --name-only "
            '"origin/${{ github.head_ref }}...HEAD")\n\n'
        ),
        '\n          echo "${{ github.event.pull_request.title }}"\n\n',
        '\n          echo "${{ github.event.issue.body }}"\n\n',
        '\n          echo "${{ github.ref }}"\n\n',
        '\n          echo "${{ github.ref_name }}"\n\n',
        '\n          echo "${{ inputs.branch }}"\n\n',
        "\n          echo \"${{ github.base_ref || 'main' }}\"\n\n",
        ('\n          echo "${{ github.base_ref }}" "${{ github.head_ref }}"\n\n'),
        '\n          echo "no interpolation"\n\n',
        "\n",
    ],
)
def testIsMaintainerControlledContextRunShellInjection_whenUnsafeOrNoExpression_returnsFalse(
    shell: str,
) -> None:
    """Any attacker-controlled expression or no expression stays reportable."""
    vulnerability = _run_shell_injection_vulnerability(shell=shell)

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is False
    )


def testIsMaintainerControlledContextRunShellInjection_whenOtherRule_returnsFalse() -> (
    None
):
    """Only the run-shell-injection rule is suppressed."""
    vulnerability = _run_shell_injection_vulnerability(
        check_id="yaml.github-actions.security.pull-request-target.pull-request-target"
    )

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is False
    )


def testIsMaintainerControlledContextRunShellInjection_whenRuleMissing_returnsFalse() -> (
    None
):
    """A missing rule id is never suppressed."""
    vulnerability = _run_shell_injection_vulnerability()
    del vulnerability["check_id"]

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is False
    )


def testIsMaintainerControlledContextRunShellInjection_whenExtraMissing_returnsFalse() -> (
    None
):
    """A finding without extra metadata is never suppressed."""
    vulnerability = _run_shell_injection_vulnerability()
    del vulnerability["extra"]

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is False
    )


def testIsMaintainerControlledContextRunShellInjection_whenMetavarsMissing_returnsFalse() -> (
    None
):
    """A finding without metavariables cannot establish the interpolations."""
    vulnerability = _run_shell_injection_vulnerability()
    del vulnerability["extra"]["metavars"]

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is False
    )


def testIsMaintainerControlledContextRunShellInjection_whenShellMetavarMissing_returnsFalse() -> (
    None
):
    """A finding without the captured run shell is never suppressed."""
    vulnerability = _run_shell_injection_vulnerability()
    del vulnerability["extra"]["metavars"]["$SHELL"]

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is False
    )


def testIsMaintainerControlledContextRunShellInjection_whenShellContentMissing_returnsFalse() -> (
    None
):
    """A shell metavariable without captured content is never suppressed."""
    vulnerability = _run_shell_injection_vulnerability()
    del vulnerability["extra"]["metavars"]["$SHELL"]["abstract_content"]

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is False
    )


def testIsMaintainerControlledContextRunShellInjection_whenShellContentNotString_returnsFalse() -> (
    None
):
    """Malformed shell metavariable content stays reportable."""
    vulnerability = _run_shell_injection_vulnerability()
    vulnerability["extra"]["metavars"]["$SHELL"]["abstract_content"] = None

    assert (
        utils.is_maintainer_controlled_context_run_shell_injection(vulnerability)
        is False
    )


def testParseResults_whenOnlyBaseRefRunShellInjection_suppressesFinding() -> None:
    """The reported github.base_ref workflow finding is suppressed end to end."""
    json_output = {
        "results": [_run_shell_injection_vulnerability()],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenHeadRefRunShellInjection_keepsFinding() -> None:
    """The same rule on the attacker-controlled head_ref stays reported."""
    shell = (
        "\n          node scripts/check-i18n.mjs $(git diff --name-only "
        '"origin/${{ github.head_ref }}...HEAD")\n\n'
    )
    vulnerability = _run_shell_injection_vulnerability(shell=shell)
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Run Shell Injection"


def testParseResults_whenMixedBaseAndHeadRefRunShellInjection_keepsFinding() -> None:
    """A run step mixing base_ref with head_ref stays reported."""
    shell = '\n          echo "${{ github.base_ref }}" "${{ github.head_ref }}"\n\n'
    vulnerability = _run_shell_injection_vulnerability(shell=shell)
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Run Shell Injection"


def testParseResults_whenOtherRuleWithBaseRefInWorkflow_keepsFinding() -> None:
    """Another GitHub Actions rule in the same workflow stays reported."""
    vulnerability = _run_shell_injection_vulnerability(
        check_id="yaml.github-actions.security.allowed-permissions.allowed-permissions"
    )
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Allowed Permissions"


WRITABLE_FILESYSTEM_SERVICE_CHECK_ID = "yaml.docker-compose.security.writable-filesystem-service.writable-filesystem-service"
WRITABLE_FILESYSTEM_SERVICE_LINES = "  testruby:"


def _writable_filesystem_service_vulnerability(
    path: str | None,
    *,
    check_id: str = WRITABLE_FILESYSTEM_SERVICE_CHECK_ID,
    lines: str = WRITABLE_FILESYSTEM_SERVICE_LINES,
) -> dict[str, Any]:
    """Build a writable-filesystem-service finding for the given path."""
    vulnerability: dict[str, Any] = {
        "check_id": check_id,
        "start": {"line": 40, "col": 3},
        "end": {"line": 40, "col": 11},
        "extra": {
            "message": (
                "Service 'testruby' is running with a writable root filesystem. "
                "This may allow malicious applications to download and run additional "
                "payloads, or modify container files. If an application inside a "
                "container has to save something temporarily consider using a tmpfs. "
                "Add 'read_only: true' to this service to prevent this."
            ),
            "lines": lines,
            "metadata": {
                "technology": ["docker-compose"],
                "impact": "HIGH",
                "references": [],
            },
            "fix": "",
        },
    }
    if path is not None:
        vulnerability["path"] = path
    return vulnerability


@pytest.mark.parametrize(
    "path",
    [
        "scanning_engine/docker/dockerfiles/docker-compose.swarm.test.yml",
        "scanning_engine/docker/dockerfiles/docker-compose.swarm.testbed.yml",
        "scanning_engine/docker/dockerfiles/docker-compose.swarm.dev.yml",
        "reporting_engine/docker/dockerfiles/docker-compose.swarm.dev.yml",
        "scanning_engine/docker/dockerfiles/docker-compose.swarm.testimage.yml",
        "infra/rabbitmq-cluster-example/docker-compose.yaml",
        (
            "/code/ogle_scanning_engine_7fa89157baf0e75ba9147baf7c467eb719fba13d/"
            "scanning_engine/docker/dockerfiles/docker-compose.swarm.test.yml"
        ),
        "docker-compose.test.yaml",
        "compose.dev.yml",
        "docker-compose.development.yml",
    ],
)
def testIsNonProductionComposeWritableFilesystemService_whenNonProductionFixture_returnsTrue(
    path: str,
) -> None:
    """Test, dev and example compose fixtures are not deployed services."""
    vulnerability = _writable_filesystem_service_vulnerability(path)

    assert (
        utils.is_non_production_compose_writable_filesystem_service(vulnerability, path)
        is True
    )


@pytest.mark.parametrize(
    "path",
    [
        "scanning_engine/docker/dockerfiles/docker-compose.swarm.prod.yml",
        "scanning_engine/docker/dockerfiles/docker-compose.swarm.yml",
        "docker-compose.yml",
        "docker-compose.yaml",
        "docker-compose.override.yml",
        "compose.yaml",
        "compose.prod.yaml",
        "scanning_engine/docker/dockerfiles/docker-compose.device.yml",
        "scanning_engine/docker/dockerfiles/docker-compose.contest.yml",
        "scanning_engine/docker/dockerfiles/docker-compose.test.yml.bak",
        "infra/examples_old/docker-compose.yaml",
        "infra/myexamples/docker-compose.yaml",
        "infra/example-deploy/docker-compose.yaml",
        "tests/docker-compose.prod.yml",
        "examples/deployment.yaml",
        "scanning_engine/docker/dockerfiles/test-values.yaml",
    ],
)
def testIsNonProductionComposeWritableFilesystemService_whenProductionOrLookalike_returnsFalse(
    path: str,
) -> None:
    """Production compose files and lookalike paths remain reportable."""
    vulnerability = _writable_filesystem_service_vulnerability(path)

    assert (
        utils.is_non_production_compose_writable_filesystem_service(vulnerability, path)
        is False
    )


@pytest.mark.parametrize(
    "check_id",
    ["writable-filesystem-service", WRITABLE_FILESYSTEM_SERVICE_CHECK_ID],
)
def testIsNonProductionComposeWritableFilesystemService_whenBareOrRegistryCheckId_returnsTrue(
    check_id: str,
) -> None:
    """Both the local bare id and the registry id end in writable-filesystem-service."""
    path = "scanning_engine/docker/dockerfiles/docker-compose.swarm.test.yml"
    vulnerability = _writable_filesystem_service_vulnerability(path, check_id=check_id)

    assert (
        utils.is_non_production_compose_writable_filesystem_service(vulnerability, path)
        is True
    )


def testIsNonProductionComposeWritableFilesystemService_whenOtherRule_returnsFalse() -> (
    None
):
    """Only writable-filesystem-service is suppressed in a non-production compose fixture."""
    path = "scanning_engine/docker/dockerfiles/docker-compose.swarm.test.yml"
    vulnerability = _writable_filesystem_service_vulnerability(
        path,
        check_id="yaml.docker-compose.security.no-new-privileges.no-new-privileges",
    )

    assert (
        utils.is_non_production_compose_writable_filesystem_service(vulnerability, path)
        is False
    )


def testIsNonProductionComposeWritableFilesystemService_whenPathMissing_returnsFalse() -> (
    None
):
    """A finding with no path is never suppressed by the path gate."""
    vulnerability = _writable_filesystem_service_vulnerability(None)

    assert (
        utils.is_non_production_compose_writable_filesystem_service(vulnerability, "")
        is False
    )


def testIsNonProductionComposeWritableFilesystemService_whenRuleMissing_returnsFalse() -> (
    None
):
    """A missing rule id is never suppressed."""
    path = "scanning_engine/docker/dockerfiles/docker-compose.swarm.test.yml"
    vulnerability = _writable_filesystem_service_vulnerability(path)
    del vulnerability["check_id"]

    assert (
        utils.is_non_production_compose_writable_filesystem_service(vulnerability, path)
        is False
    )


def testIsNonProductionComposeWritableFilesystemService_whenLongDotSegmentedNonComposeName_returnsFalse() -> (
    None
):
    """The compose filename pattern must reject a long dot-segmented non-compose
    basename in linear time instead of backtracking over every partition."""
    path = "docker-compose." + ".".join(["segment"] * 40) + ".py"
    vulnerability = _writable_filesystem_service_vulnerability(path)

    assert (
        utils.is_non_production_compose_writable_filesystem_service(vulnerability, path)
        is False
    )


def testParseResults_whenNonProductionComposeWritableFilesystemService_suppressesFinding() -> (
    None
):
    """The reported test compose finding is suppressed end to end."""
    path = "scanning_engine/docker/dockerfiles/docker-compose.swarm.test.yml"
    json_output = {
        "results": [_writable_filesystem_service_vulnerability(path)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenNonProductionComposeFileScan_suppressesFinding() -> None:
    """A file scan carries the non-production compose path on the top-level output."""
    path = "scanning_engine/docker/dockerfiles/docker-compose.swarm.test.yml"
    json_output = {
        "path": path,
        "results": [_writable_filesystem_service_vulnerability(None)],
    }

    assert list(utils.parse_results(json_output)) == []


@pytest.mark.parametrize(
    "path",
    [
        "scanning_engine/docker/dockerfiles/docker-compose.swarm.testbed.yml",
        "scanning_engine/docker/dockerfiles/docker-compose.swarm.dev.yml",
        "reporting_engine/docker/dockerfiles/docker-compose.swarm.dev.yml",
        "infra/rabbitmq-cluster-example/docker-compose.yaml",
    ],
)
def testParseResults_whenComposeRecurrenceFixture_suppressesFinding(path: str) -> None:
    """Every recurrence compose fixture stays suppressed end to end."""
    json_output = {
        "results": [_writable_filesystem_service_vulnerability(path)],
    }

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenProductionComposeWritableFilesystemService_keepsFinding() -> (
    None
):
    """The same rule in a production compose file remains reported."""
    path = "scanning_engine/docker/dockerfiles/docker-compose.swarm.prod.yml"
    json_output = {
        "results": [_writable_filesystem_service_vulnerability(path)],
    }

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Writable Filesystem Service"


def testParseResults_whenOtherRuleInNonProductionCompose_keepsFinding() -> None:
    """Another docker-compose rule in the test compose file stays reported."""
    path = "scanning_engine/docker/dockerfiles/docker-compose.swarm.test.yml"
    vulnerability = _writable_filesystem_service_vulnerability(
        path,
        check_id="yaml.docker-compose.security.no-new-privileges.no-new-privileges",
    )
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "No New Privileges"


RAW_HTML_FORMAT_CHECK_ID = (
    "javascript.express.security.injection.raw-html-format.raw-html-format"
)
RAW_HTML_FORMAT_TICKET_TEMPLATE = (
    '`<p>This report was generated from the <a href="/assessments/${a.id}">'
    "${escapeHtml(a.title)}</a> assessment (questionnaire <strong>"
    "${escapeHtml(a.questionnaire.title)}</strong>, ${escapeHtml(fw)}) for "
    "${escapeHtml(client.name)}.</p><p>${prog.answered} of ${prog.total} "
    "questions completed. Overall compliance: <strong>"
    "${prog.compliance == null ? 'n/a' : `${prog.compliance}%`}</strong>.</p>`"
)
RAW_HTML_FORMAT_TICKET_LINES = (
    "narratives: [{ id: newId(), title: 'Assessment Summary', body: "
    f"{RAW_HTML_FORMAT_TICKET_TEMPLATE}, tags: [], source: 'assessment' }}],"
)


def _raw_html_format_vulnerability(
    template: str = RAW_HTML_FORMAT_TICKET_TEMPLATE,
    *,
    lines: str | None = None,
    check_id: str = RAW_HTML_FORMAT_CHECK_ID,
) -> dict[str, Any]:
    """Build a raw-html-format finding whose match span covers ``template``."""
    if lines is None:
        lines = (
            RAW_HTML_FORMAT_TICKET_LINES
            if template == RAW_HTML_FORMAT_TICKET_TEMPLATE
            else f"const body = {template};"
        )
    start_col = lines.index(template) + 1
    return {
        "check_id": check_id,
        "start": {"line": 632, "col": start_col},
        "end": {"line": 632, "col": start_col + len(template)},
        "path": "server/routes/assessments.js",
        "extra": {
            "lines": lines,
            "message": (
                "User data flows into the host portion of this manually-constructed "
                "HTML. This can introduce a Cross-Site-Scripting (XSS) vulnerability "
                "if this comes from user-provided input. Consider using a "
                "sanitization library such as DOMPurify to sanitize the HTML within."
            ),
            "metadata": {
                "technology": ["express"],
                "impact": "MEDIUM",
                "references": [],
            },
            "severity": "WARNING",
        },
    }


def testIsEscapedTemplateLiteralRawHtmlFormat_whenTicketSnippet_returnsTrue() -> None:
    """The ticket template escapes every user-supplied text interpolation."""
    vulnerability = _raw_html_format_vulnerability()

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is True


@pytest.mark.parametrize(
    "template",
    [
        RAW_HTML_FORMAT_TICKET_TEMPLATE,
        "`<p>${escapeHtml(title)}</p>`",
        "`<p>${escapeHtml( title )}</p>`",
        "`<p>${escapeHtml(a.title)} ${a.id}</p>`",
        "`<p>${escapeHtml(a.title)} ${prog.compliance === null ? 'n/a' : `${prog.compliance}%`}</p>`",
        "`<p>${escapeHtml(a.title)} ${null !== prog.compliance ? `${prog.compliance}%` : 'n/a'}</p>`",
        "`<p>${prog.compliance == null ? escapeHtml(fallback) : `${prog.compliance}%`}</p>`",
        "`<p>${0} ${1.5} ${(escapeHtml(title))}</p>`",
    ],
)
def testIsEscapedTemplateLiteralRawHtmlFormat_whenEscapedTemplate_returnsTrue(
    template: str,
) -> None:
    """Escaped text plus numeric IDs, counters and null-checked conditionals is safe."""
    vulnerability = _raw_html_format_vulnerability(template)

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is True


def testIsEscapedTemplateLiteralRawHtmlFormat_whenBareCheckId_returnsTrue() -> None:
    """Local opengrep output uses the bare raw-html-format rule id."""
    vulnerability = _raw_html_format_vulnerability(check_id="raw-html-format")

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is True


@pytest.mark.parametrize(
    "template",
    [
        "`<p>${escapeHtml(a.title)} ${client.name}</p>`",
        "`<p>${escapeHtml(a.title)} ${req.query.title}</p>`",
        "`<p>${escapeHtml(a.title)} ${req.query.id}</p>`",
        "`<p>${escapeHtml(a.title)} ${request.body.count}</p>`",
        "`<p>${escapeHtml(a.title)} ${a.title}</p>`",
        "`<p>${escapeHtml(a.title) + rawHtml}</p>`",
        "`<p>${escapeHtml(a.title).trim()}</p>`",
        "`<p>${helper.escapeHtml(a.title)}</p>`",
        "`<p>${escapeHtml(a.title)} ${prog.compliance == null ? 'n/a' : client.name}</p>`",
        "`<p>${prog.compliance ? escapeHtml(a.title) : 'n/a'}</p>`",
        "`<p>${a.id}</p>`",
        "`<p>${escapeHtml(a.title)} ${escapingHelper(a.title)}</p>`",
        "`<p>${escapeHtml(a.title)} ${`${client.name}`}</p>`",
        "`<p>${escapeHtml(a.title)} ${prog.compliance == null ? client.name : 'n/a'}</p>`",
        "`<p>${prog.compliance == null ? 'n/a' : `${prog.compliance}%`}</p>`",
    ],
)
def testIsEscapedTemplateLiteralRawHtmlFormat_whenRawOrCompoundInterpolation_returnsFalse(
    template: str,
) -> None:
    """Raw user data, unsupported calls and untrusted conditionals stay reportable."""
    vulnerability = _raw_html_format_vulnerability(template)

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is False


def testIsEscapedTemplateLiteralRawHtmlFormat_whenConcatenation_returnsFalse() -> None:
    """A concatenated raw-HTML sink is not a template literal and stays reported."""
    template = '"<p>" + escapeHtml(a.title) + "</p>"'
    vulnerability = _raw_html_format_vulnerability(template)

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is False


def testIsEscapedTemplateLiteralRawHtmlFormat_whenOtherRule_returnsFalse() -> None:
    """Another rule using the same template stays reportable."""
    vulnerability = _raw_html_format_vulnerability(
        check_id="javascript.express.security.injection.other-rule.other-rule"
    )

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is False


def testIsEscapedTemplateLiteralRawHtmlFormat_whenExtraMissing_returnsFalse() -> None:
    """Missing evidence is never suppressed."""
    vulnerability = _raw_html_format_vulnerability()
    del vulnerability["extra"]

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is False


def testIsEscapedTemplateLiteralRawHtmlFormat_whenBoundsMalformed_returnsFalse() -> (
    None
):
    """Malformed match bounds are never suppressed."""
    vulnerability = _raw_html_format_vulnerability()
    vulnerability["start"]["col"] = 0

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is False


@pytest.mark.parametrize(
    "template",
    [
        pytest.param(
            "`<p>${" + "(" * 2000 + "escapeHtml(title)" + ")" * 2000 + "}</p>`",
            id="nested-parens",
        ),
        pytest.param(
            "`<p>${" + "`${" * 600 + "escapeHtml(title)" + "}`" * 600 + "}</p>`",
            id="nested-templates",
        ),
    ],
)
def testIsEscapedTemplateLiteralRawHtmlFormat_whenDeeplyNested_returnsFalse(
    template: str,
) -> None:
    """Deeply nested expressions decline suppression instead of raising."""
    vulnerability = _raw_html_format_vulnerability(template)

    assert utils.is_escaped_template_literal_raw_html_format(vulnerability) is False


def testParseResults_whenEscapedTemplateRawHtmlFormat_suppressesFinding() -> None:
    """The reported escaped HTML template finding is suppressed end to end."""
    json_output = {"results": [_raw_html_format_vulnerability()]}

    assert list(utils.parse_results(json_output)) == []


def testParseResults_whenRawInterpolationInEscapedTemplate_keepsFinding() -> None:
    """A raw user-data interpolation in the same template keeps the finding."""
    template = "`<p>${escapeHtml(a.title)} ${client.name}</p>`"
    json_output = {"results": [_raw_html_format_vulnerability(template)]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
    assert findings[0].entry.title == "Raw Html Format"


def testParseResults_whenOtherRuleWithEscapedTemplate_keepsFinding() -> None:
    """Another rule on the escaped template remains reported."""
    vulnerability = _raw_html_format_vulnerability(
        check_id="javascript.express.security.injection.other-rule.other-rule"
    )
    json_output = {"results": [vulnerability]}

    findings = list(utils.parse_results(json_output))

    assert len(findings) == 1
