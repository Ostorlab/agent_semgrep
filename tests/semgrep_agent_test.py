"""Unittests for Semgrep agent."""

import json
import subprocess

from ostorlab.agent.message import message
from pytest_mock import plugin

from agent import semgrep_agent

JSON_OUTPUT = b"""
{
  "errors": [],
  "paths": {
    "_comment": "<add --verbose for a list of skipped paths>",
    "scanned": [
      "/tmp/tmpza6g8qu0.java"
    ]
  },
  "results": [
    {
      "check_id": "java.lang.security.audit.cbc-padding-oracle.cbc-padding-oracle",
      "end": {
        "col": 66,
        "line": 28,
        "offset": 791
      },
      "extra": {
        "engine_kind": "OSS",
        "fingerprint": "[REDACTED]",
        "fix": "AES/GCM/NoPadding",
        "is_ignored": false,
        "lines": "        Cipher cipher = Cipher.getInstance('AES/CBC/PKCS5Padding');",
        "message": "Using CBC with PKCS5Padding is susceptible to padding oracle attacks. A malicious actor could discern the difference between plaintext with valid or invalid padding. Further, CBC mode does not include any integrity checks. Use 'AES/GCM/NoPadding' instead.",
        "metadata": {
          "category": "security",
          "confidence": "HIGH",
          "cwe": [
            "CWE-327: Use of a Broken or Risky Cryptographic Algorithm"
          ],
          "impact": "MEDIUM",
          "license": "Commons Clause License Condition v1.0[LGPL-2.1-only]",
          "likelihood": "HIGH",
          "owasp": [
            "A03:2017 - Sensitive Data Exposure",
            "A02:2021 - Cryptographic Failures"
          ],
          "references": [
            "https://capec.mitre.org/data/definitions/463.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
            "https://find-sec-bugs.github.io/bugs.htm#CIPHER_INTEGRITY"
          ],
          "semgrep.dev": {
            "rule": {
              "origin": "community",
              "rule_id": "ZqU5oD",
              "url": "https://semgrep.dev/playground/r/zyTeEO/java.lang.security.audit.cbc-padding-oracle.cbc-padding-oracle",
              "version_id": "zyTeEO"
            }
          },
          "shortlink": "https://sg.run/ydxr",
          "source": "https://semgrep.dev/r/java.lang.security.audit.cbc-padding-oracle.cbc-padding-oracle",
          "source-rule-url": "https://find-sec-bugs.github.io/bugs.htm#PADDING_ORACLE",
          "subcategory": [
            "audit"
          ],
          "technology": [
            "java"
          ]
        },
        "metavars": {},
        "severity": "WARNING"
      },
      "path": "/tmp/tmpza6g8qu0.java",
      "start": {
        "col": 44,
        "line": 28,
        "offset": 769
      }
    }
  ],
  "version": "1.17.1"
}"""


EMPTY_JSON_OUTPUT = b"""
{
  "errors": [],
  "paths": {
    "_comment": "<add --verbose for a list of skipped paths>",
    "scanned": [
      "/tmp/tmpxqhzjli3.java"
    ]
  },
  "results": [],
  "version": "1.17.1"
}"""

ERROR_MESSAGE = b"""
semgrep error: Invalid rule schema
  --> .semgrep/settings.yml:1
1 | anonymous_user_id: e274d9a4-8bac-4a87-b4a2-83243557981a
2 | has_shown_metrics_notification: true

One of these properties is missing: 'rules'

[ERROR] invalid configuration file found (1 configs were invalid)
"""

EMPTY_ERROR_MESSAGE = b""


def testAgentSemgrep_whenAnalysisRunsWithoutErrors_emitsBackVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the semgrep analysis runs without errors and yields vulnerabilities.
    """
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(JSON_OUTPUT, EMPTY_ERROR_MESSAGE),
    )

    test_agent.process(scan_message_file)
    vuln = agent_mock[0].data

    assert vuln["title"] == "Cbc Padding Oracle"
    assert vuln["risk_rating"] == "MEDIUM"
    assert vuln["recommendation"] == "AES/GCM/NoPadding"
    assert (
        vuln["description"]
        == "Using CBC with PKCS5Padding is susceptible to padding oracle attacks. "
        "A malicious actor could discern the difference between plaintext with "
        "valid or invalid padding. Further, CBC mode does not include any "
        "integrity checks. Use 'AES/GCM/NoPadding' instead."
    )
    assert vuln["references"] == [
        {
            "title": "capec.mitre.org",
            "url": "https://capec.mitre.org/data/definitions/463.html",
        },
        {
            "title": "cheatsheetseries.owasp.org",
            "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
        },
        {
            "title": "find-sec-bugs.github.io",
            "url": "https://find-sec-bugs.github.io/bugs.htm#CIPHER_INTEGRITY",
        },
    ]
    assert not any(
        [
            vuln["has_public_exploit"],
            vuln["privacy_issue"],
            vuln["targeted_by_malware"],
            vuln["targeted_by_nation_state"],
            vuln["targeted_by_ransomware"],
        ]
    )
    assert vuln["security_issue"] is True
    assert (
        vuln["technical_detail"]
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
    assert vuln["vulnerability_location"] is not None
    assert vuln["vulnerability_location"]["metadata"][0]["type"] == "FILE_PATH"
    assert (
        vuln["vulnerability_location"]["metadata"][0]["value"]
        == "tests/files/vulnerable.java"
    )
    assert vuln["vulnerability_location"]["android_store"] is not None
    assert vuln["vulnerability_location"]["android_store"]["package_name"] == "a.b.c"
    assert vuln["dna"] == (
        '{"lines": "Cipher cipher = Cipher.getInstance(\'AES/CBC/PKCS5Padding\');", "location": {"android_store": '
        '{"package_name": "a.b.c"}, "metadata": [{"type": "CODE_LOCATION", "value": "Cipher cipher = Cipher.getInstance(\'AES/CBC/PKCS5Padding\');"}, {"type": "FILE_PATH", "value": "tests/files/vulnerable.java"}]}, '
        '"title": "Cbc Padding Oracle"}'
    )


def testAgentSemgrep_whenAnalysisRunsWithoutPathWithoutErrors_emitsBackVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the semgrep analysis runs without a path provided and without errors and yields vulnerabilities.
    """
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(JSON_OUTPUT, EMPTY_ERROR_MESSAGE),
    )

    del scan_message_file.data["path"]
    test_agent.process(scan_message_file)
    vuln = agent_mock[0].data

    assert vuln["title"] == "Cbc Padding Oracle"
    assert vuln["risk_rating"] == "MEDIUM"
    assert vuln["recommendation"] == "AES/GCM/NoPadding"
    assert (
        vuln["description"]
        == "Using CBC with PKCS5Padding is susceptible to padding oracle attacks. "
        "A malicious actor could discern the difference between plaintext with "
        "valid or invalid padding. Further, CBC mode does not include any "
        "integrity checks. Use 'AES/GCM/NoPadding' instead."
    )

    assert vuln["references"] == [
        {
            "title": "capec.mitre.org",
            "url": "https://capec.mitre.org/data/definitions/463.html",
        },
        {
            "title": "cheatsheetseries.owasp.org",
            "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
        },
        {
            "title": "find-sec-bugs.github.io",
            "url": "https://find-sec-bugs.github.io/bugs.htm#CIPHER_INTEGRITY",
        },
    ]
    assert not any(
        [
            vuln["has_public_exploit"],
            vuln["privacy_issue"],
            vuln["targeted_by_malware"],
            vuln["targeted_by_nation_state"],
            vuln["targeted_by_ransomware"],
        ]
    )
    assert vuln["security_issue"] is True
    assert (
        vuln["technical_detail"]
        == "Cbc Padding Oracle: Using CBC with PKCS5Padding is susceptible to padding "
        "oracle attacks. A malicious actor could discern the difference between "
        "plaintext with valid or invalid padding. Further, CBC mode does not include "
        "any integrity checks. Use 'AES/GCM/NoPadding' instead.\n"
        "    \n"
        "The issue was detected in `/tmp/tmpza6g8qu0.java`, line `28`, column `44`, "
        "below is a code snippet from the vulnerable code\n"
        "```java\n"
        "Cipher cipher = Cipher.getInstance('AES/CBC/PKCS5Padding');\n"
        "```"
    )
    assert vuln["dna"] == (
        '{"lines": "Cipher cipher = Cipher.getInstance(\'AES/CBC/PKCS5Padding\');", "location": {"android_store":'
        ' {"package_name": "a.b.c"}, "metadata": [{"type": "CODE_LOCATION", "value": "Cipher cipher = Cipher.getInstance(\'AES/CBC/PKCS5Padding\');"}, {"type": "FILE_PATH", "value": "/tmp/tmpza6g8qu0.java"}]}, "tit'
        'le": "Cbc Padding Oracle"}'
    )


def testAgentSemgrep_whenAnalysisRunsWithoutErrors_doesNotEmitBackVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the semgrep analysis runs without errors and does not yield vulnerabilities.
    """
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(EMPTY_JSON_OUTPUT, EMPTY_ERROR_MESSAGE),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentSemgrep_whenAnalysisRunsWithErrors_doesNotEmitBackVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the semgrep analysis runs without errors and does not yield vulnerabilities.
    """
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(EMPTY_JSON_OUTPUT, ERROR_MESSAGE),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentSemgrep_whenAnalysisRunsWithTimeout_doesNotEmitBackVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the process execution:
    case where the process runs with timeout.
    """
    mocker.patch(
        "subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="", timeout=30)
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentSemgrep_whenAnalysisRunsWithCalledProcessError_doesNotEmitBackVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the process execution:
    case where the process runs with called process error.
    """
    mocker.patch(
        "subprocess.run",
        side_effect=subprocess.CalledProcessError(cmd="", returncode=2),
    )

    test_agent.process(scan_message_file)

    assert len(agent_mock) == 0


def testAgentSemgrep_whenAnalysisRunsOnJsFile_emitsBackVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_js_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the semgrep analysis runs without a path provided and without errors and yields vulnerabilities.
    """
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(JSON_OUTPUT, EMPTY_ERROR_MESSAGE),
    )

    test_agent.process(scan_message_js_file)

    assert len(agent_mock) > 0


def testAgentSemgrep_whenAnalysisRunsOnCompressedJsFile_emitsNoVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    scan_message_compressed_js_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unittest for the full life cycle of the agent:
    case where the semgrep analysis runs with a compressed js file shouldn't yield vulnerabilities.
    """
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(JSON_OUTPUT, EMPTY_ERROR_MESSAGE),
    )

    test_agent.process(scan_message_compressed_js_file)

    assert len(agent_mock) == 0


def testAgentSemgrep_whenValidMessage_constructCorrectCommand(
    test_agent: semgrep_agent.SemgrepAgent,
    scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unit test testing semgrep command construction."""
    command_mock = mocker.patch(
        "subprocess.run",
        side_effect=subprocess.CalledProcessError(cmd="", returncode=2),
    )

    test_agent.process(scan_message_file)

    assert command_mock.call_args.args[0][0] == "opengrep"
    assert command_mock.call_args.args[0][1] == "scan"
    assert command_mock.call_args.args[0][2] == "-q"
    assert command_mock.call_args.args[0][3] == "--config"
    assert command_mock.call_args.args[0][4] == "auto"
    assert command_mock.call_args.args[0][5] == "--timeout"
    assert command_mock.call_args.args[0][6] == "120"
    assert command_mock.call_args.args[0][7] == "--timeout-threshold"
    assert command_mock.call_args.args[0][8] == "0"
    assert command_mock.call_args.args[0][9] == "--max-target-bytes"
    assert command_mock.call_args.args[0][10] == "524288000"
    assert command_mock.call_args.args[0][11] == "--max-memory"
    assert command_mock.call_args.args[0][12] == "2147483648"
    assert command_mock.call_args.args[0][13] == "--json"


def testAgentSemgrep_whenIosAsset_addsIosAssetToVulnLocation(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    ios_scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unit test for the full life cycle of the agent:
    case where the semgrep analysis runs without errors and yields vulnerabilities.
    """
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(JSON_OUTPUT, EMPTY_ERROR_MESSAGE),
    )

    test_agent.process(ios_scan_message_file)
    vuln = agent_mock[0].data

    assert vuln["title"] == "Cbc Padding Oracle"
    assert vuln["risk_rating"] == "MEDIUM"
    assert vuln["recommendation"] == "AES/GCM/NoPadding"
    assert vuln["security_issue"] is True
    assert vuln["vulnerability_location"] is not None
    assert vuln["vulnerability_location"]["metadata"][0]["type"] == "FILE_PATH"
    assert (
        vuln["vulnerability_location"]["metadata"][0]["value"]
        == "tests/files/vulnerable.java"
    )
    assert vuln["vulnerability_location"]["ios_store"] is not None
    assert vuln["vulnerability_location"]["ios_store"]["bundle_id"] == "a.b.c"
    assert vuln["dna"] == (
        '{"lines": "Cipher cipher = Cipher.getInstance(\'AES/CBC/PKCS5Padding\');", "location": {"ios_store": '
        '{"bundle_id": "a.b.c"}, "metadata": [{"type": "CODE_LOCATION", "value": "Cipher cipher = Cipher.getInstance(\'AES/CBC/PKCS5Padding\');"}, {"type": "FILE_PATH", "value": "tests/files/vulnerable.java"}]}, '
        '"title": "Cbc Padding Oracle"}'
    )


def testAgentSemgrep_whenHarmonyOSAsset_addsHarmonyOSAssetToVulnLocation(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    harmonyos_scan_message_file: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Unit test for the full life cycle of the agent with HarmonyOS metadata."""
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(JSON_OUTPUT, EMPTY_ERROR_MESSAGE),
    )

    test_agent.process(harmonyos_scan_message_file)
    vuln = agent_mock[0].data

    assert vuln["title"] == "Cbc Padding Oracle"
    assert vuln["risk_rating"] == "MEDIUM"
    assert vuln["recommendation"] == "AES/GCM/NoPadding"
    assert vuln["security_issue"] is True
    assert vuln["vulnerability_location"] is not None
    assert vuln["vulnerability_location"]["metadata"][0]["type"] == "FILE_PATH"
    assert (
        vuln["vulnerability_location"]["metadata"][0]["value"]
        == "tests/files/vulnerable.java"
    )
    assert vuln["vulnerability_location"]["harmonyos_store"] is not None
    assert vuln["vulnerability_location"]["harmonyos_store"]["bundle_name"] == "a.b.c"
    assert vuln["dna"] == (
        '{"lines": "Cipher cipher = Cipher.getInstance(\'AES/CBC/PKCS5Padding\');", "location": {"harmonyos_store": '
        '{"bundle_name": "a.b.c"}, "metadata": [{"type": "CODE_LOCATION", "value": "Cipher cipher = Cipher.getInstance(\'AES/CBC/PKCS5Padding\');"}, {"type": "FILE_PATH", "value": "tests/files/vulnerable.java"}]}, '
        '"title": "Cbc Padding Oracle"}'
    )


def testAgentSemgrep_whenRepositoryAsset_emitsBackVulnerabilityWithRepositoryLocation(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    repository_commit_hash: str,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure repository assets are scanned and emit repository vulnerability location."""
    del agent_persist_mock
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(JSON_OUTPUT, EMPTY_ERROR_MESSAGE),
    )

    test_agent.process(repository_asset_message)
    vuln = agent_mock[0].data

    assert vuln["vulnerability_location"] is not None
    assert vuln["vulnerability_location"]["repository"] == {
        "repository_url": "https://github.com/org/repo.git",
        "commit_hash": repository_commit_hash,
        "provider": "GITHUB",
    }
    assert vuln["vulnerability_location"]["metadata"][0]["type"] == "FILE_PATH"
    assert (
        vuln["vulnerability_location"]["metadata"][0]["value"]
        == "/tmp/tmpza6g8qu0.java"
    )


def testSemgrepAgent_whenRepositoryMessageHasNoProvider_shouldEmitVulnerabilityWithGitProvider(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    repository_commit_hash: str,
    mocker: plugin.MockerFixture,
) -> None:
    """Repository assets without provider metadata default to a generic Git location."""
    repository_asset_message = message.Message.from_data(
        "v3.asset.repository",
        data={
            "repository_url": "https://github.com/org/repo.git",
            "commit_hash": repository_commit_hash,
        },
    )

    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(
            b'{"results": [{"check_id": "java.lang.security.audit.cbc-padding-oracle.cbc-padding-oracle", "path": "/tmp/tmpza6g8qu0.java", "start": {"line": 15, "col": 14}, "end": {"line": 15, "col": 63}, "extra": {"message": "Using CBC with PKCS5Padding is susceptible to padding oracle attacks. A malicious actor could decrypt the cipher text if they are able to observe error messages. Use AES/GCM/NoPadding or ChaCha20/Poly1305 instead.", "metadata": {"category": "security", "cwe": ["CWE-327: Use of a Broken or Risky Cryptographic Algorithm"], "license": "Commons Clause License Condition v1.0[scl0]", "owasp": ["A03:2017 - Sensitive Data Exposure", "A02:2021 - Cryptographic Failures"], "references": ["https://capec.mitre.org/data/definitions/463.html", "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html"], "source-rule-url": "https://find-sec-bugs.github.io/bugs.htm#PADDING_ORACLE", "technology": ["java"], "vulnerability_class": ["Cryptographic Issues"]}, "metavars": {}, "lines": "      Cipher c = Cipher.getInstance(\\"AES/CBC/PKCS5Padding\\");", "severity": "WARNING"}}], "errors": []}',
            b"",
        ),
    )

    test_agent.process(repository_asset_message)
    vuln = agent_mock[0].data

    assert vuln["vulnerability_location"] is not None
    assert vuln["vulnerability_location"]["repository"] == {
        "repository_url": "https://github.com/org/repo.git",
        "commit_hash": repository_commit_hash,
        "provider": "GIT",
    }


def testAgentSemgrep_whenRepositoryArchiveAsset_emitsBackVulnerabilityWithRepositoryArchiveLocation(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_archive_asset_message: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure repository archive assets emit a repository archive vulnerability location."""
    del agent_mock
    del agent_persist_mock
    report_vulnerability_mock = mocker.patch.object(test_agent, "report_vulnerability")
    mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=JSON_OUTPUT,
            stderr=EMPTY_ERROR_MESSAGE,
        ),
    )

    test_agent.process(repository_archive_asset_message)

    vulnerability_location = report_vulnerability_mock.call_args.kwargs[
        "vulnerability_location"
    ]
    assert vulnerability_location is not None
    vulnerability_location_dict: dict[str, object] = vulnerability_location.to_dict()
    repository_archive_location = vulnerability_location_dict["repository_archive"]
    assert isinstance(repository_archive_location, dict)
    assert (
        repository_archive_location["content_url"]
        == "https://example.com/uploads/62f54a92-6d5f-4ce8-848e-adf13ff79fee"
    )
    assert vulnerability_location_dict.get("repository") is None
    metadata = vulnerability_location_dict["metadata"]
    assert isinstance(metadata, list)
    assert metadata[0]["type"] == "FILE_PATH"
    assert metadata[0]["value"] == "/tmp/tmpza6g8qu0.java"


def testProcess_whenRepositoryFindingIsUnderCheckoutDirectory_reportsRepositoryRelativePath(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    repository_commit_hash: str,
    mocker: plugin.MockerFixture,
) -> None:
    del agent_persist_mock
    checkout_path = f"{semgrep_agent.ASSETS_CODE_PATH}/repo_{repository_commit_hash}"
    json_output = json.loads(JSON_OUTPUT)
    json_output["results"][0]["path"] = f"{checkout_path}/src/Crypto.java"
    mocker.patch(
        "agent.semgrep_agent._run_analysis",
        return_value=(json.dumps(json_output).encode(), EMPTY_ERROR_MESSAGE),
    )

    test_agent.process(repository_asset_message)

    vuln = agent_mock[0].data
    assert vuln["vulnerability_location"]["metadata"][0]["value"] == "src/Crypto.java"
    assert checkout_path not in vuln["technical_detail"]


def testProcess_whenRepositoryArchiveAssetWithoutContentUrl_shouldNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_archive_asset_message_without_content_url: message.Message,
    mocker: plugin.MockerFixture,
) -> None:
    """A repository archive asset without a content_url is refused and never scanned."""
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    run_analysis_mock = mocker.patch("agent.semgrep_agent._run_analysis")

    test_agent.process(repository_archive_asset_message_without_content_url)

    command_mock.assert_not_called()
    run_analysis_mock.assert_not_called()
    assert len(agent_mock) == 0


def testProcess_whenRepositoryAsset_shouldScanAssetDirectory(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_asset_message: message.Message,
    repository_commit_hash: str,
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure repository assets are scanned in their extracted asset directory."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=EMPTY_JSON_OUTPUT,
            stderr=EMPTY_ERROR_MESSAGE,
        ),
    )

    test_agent.process(repository_asset_message)

    expected_scan_path: str = (
        f"{semgrep_agent.ASSETS_CODE_PATH}/repo_{repository_commit_hash}"
    )
    assert command_mock.call_args.args[0][-1] == expected_scan_path


def testProcess_whenRepositoryArchiveAsset_shouldScanAssetDirectory(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Ensure repository archive assets are scanned in their extracted asset directory."""
    del agent_mock
    del agent_persist_mock
    repository_archive_asset_message: message.Message = message.Message.from_data(
        selector="v3.asset.file.repository_archive",
        data={
            "content_url": (
                "https://example.com/uploads/62f54a92-6d5f-4ce8-848e-adf13ff79fee"
            ),
            "path": "repo-main.zip",
        },
    )
    command_mock = mocker.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=EMPTY_JSON_OUTPUT,
            stderr=EMPTY_ERROR_MESSAGE,
        ),
    )

    test_agent.process(repository_archive_asset_message)

    expected_scan_path: str = (
        f"{semgrep_agent.ASSETS_CODE_PATH}/62f54a92-6d5f-4ce8-848e-adf13ff79fee"
    )
    assert command_mock.call_args.args[0][-1] == expected_scan_path


def testProcess_whenRepositoryAssetDirectoryEscapesAssetsCodePath_shouldNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Repository asset directories outside /code are rejected before scanning."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    repository_asset_message: message.Message = message.Message.from_data(
        selector="v3.asset.repository",
        data={
            "repository_url": "https://github.com/org/repo.git",
            "commit_hash": "../secret",
            "provider": "GITHUB",
        },
    )

    test_agent.process(repository_asset_message)

    command_mock.assert_not_called()


def testProcess_whenRepositoryArchiveAssetDirectoryEscapesAssetsCodePath_shouldNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """Repository archive asset directories outside /code are rejected before scanning."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    repository_archive_asset_message: message.Message = message.Message.from_data(
        selector="v3.asset.file.repository_archive",
        data={
            "content_url": "https://example.com/uploads/..",
            "path": "repo-main.zip",
        },
    )

    test_agent.process(repository_archive_asset_message)

    command_mock.assert_not_called()


def testProcess_whenRepositoryAssetHasEmptyUrl_shouldNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_commit_hash: str,
    mocker: plugin.MockerFixture,
) -> None:
    """An empty repository_url is refused rather than falling back to the shared /code root."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    repository_asset_message = message.Message.from_data(
        selector="v3.asset.repository",
        data={"repository_url": "", "commit_hash": repository_commit_hash},
    )

    test_agent.process(repository_asset_message)

    command_mock.assert_not_called()


def testProcess_whenRepositoryAssetHasEmptyCommitHash_shouldNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """An empty commit_hash is refused rather than falling back to the shared /code root."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    repository_asset_message = message.Message.from_data(
        selector="v3.asset.repository",
        data={"repository_url": "https://github.com/org/repo.git", "commit_hash": ""},
    )

    test_agent.process(repository_asset_message)

    command_mock.assert_not_called()


def testProcess_whenRepositoryAssetHasMissingUrl_shouldNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_commit_hash: str,
    mocker: plugin.MockerFixture,
) -> None:
    """A repository asset with no repository_url at all is refused before scanning."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    repository_asset_message = message.Message.from_data(
        selector="v3.asset.repository",
        data={"commit_hash": repository_commit_hash},
    )

    test_agent.process(repository_asset_message)

    command_mock.assert_not_called()


def testProcess_whenRepositoryArchiveAssetHasEmptyContentUrl_shouldNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """An empty content_url is refused rather than scanning the shared /code root silently."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    repository_archive_asset_message = message.Message.from_data(
        selector="v3.asset.file.repository_archive",
        data={"content_url": "", "path": "repo-main.zip"},
    )

    test_agent.process(repository_archive_asset_message)

    command_mock.assert_not_called()


def testProcess_whenRepositoryArchiveAssetHasMalformedContentUrl_shouldNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """A content_url that does not follow the `uploads/<uuid>` shape is refused and never scanned."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    repository_archive_asset_message = message.Message.from_data(
        selector="v3.asset.file.repository_archive",
        data={
            "content_url": "https://github.com/org/repo/archive/main.zip",
            "path": "repo-main.zip",
        },
    )

    test_agent.process(repository_archive_asset_message)

    command_mock.assert_not_called()


def testProcess_whenRepositoryUrlHasNoPath_shouldRejectInvalidAssetDirectoryAndNotScan(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_commit_hash: str,
    mocker: plugin.MockerFixture,
) -> None:
    """A repository URL with no path yields a directory name starting with `_` that is rejected."""
    del agent_mock
    del agent_persist_mock
    command_mock = mocker.patch("subprocess.run")
    repository_asset_message = message.Message.from_data(
        selector="v3.asset.repository",
        data={
            "repository_url": "https://github.com",
            "commit_hash": repository_commit_hash,
            "provider": "GITHUB",
        },
    )

    test_agent.process(repository_asset_message)

    command_mock.assert_not_called()


def testProcess_whenRepositoryAssetHasInvalidValues_shouldNotEmitVulnerability(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    repository_commit_hash: str,
    mocker: plugin.MockerFixture,
) -> None:
    """A repository asset refused for missing metadata emits no vulnerability at all."""
    del agent_persist_mock
    mocker.patch("agent.semgrep_agent._run_analysis")
    repository_asset_message = message.Message.from_data(
        selector="v3.asset.repository",
        data={"repository_url": "", "commit_hash": repository_commit_hash},
    )

    test_agent.process(repository_asset_message)

    assert len(agent_mock) == 0


def testAgentSemgrep_whenFilePathIsExcluded_notProcessMessage(
    test_agent_with_exclude_path_regexes: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    """A file whose path matches an exclude pattern is skipped before any content fetch or scan."""
    del agent_persist_mock
    run_analysis_mock = mocker.patch("agent.semgrep_agent._run_analysis")
    get_content_mock = mocker.patch("agent.semgrep_agent.utils.get_file_content")
    file_message = message.Message.from_data(
        selector="v3.asset.file",
        data={"content": b"public class A {}", "path": "/workspace/src/A.java"},
    )

    test_agent_with_exclude_path_regexes.process(file_message)

    assert get_content_mock.call_count == 0
    assert run_analysis_mock.call_count == 0
    assert len(agent_mock) == 0


def testProcess_whenRepositoryCheckoutChangesCommit_keepsDnaAndReportsEachCommit(
    test_agent: semgrep_agent.SemgrepAgent,
    agent_mock: list[message.Message],
    agent_persist_mock: dict[str | bytes, str | bytes],
    mocker: plugin.MockerFixture,
) -> None:
    del agent_persist_mock
    commits = ["a" * 40, "b" * 40]
    outputs = []
    for commit_hash in commits:
        json_output = json.loads(JSON_OUTPUT)
        json_output["results"][0]["path"] = (
            f"{semgrep_agent.ASSETS_CODE_PATH}/repo_{commit_hash}/api/users.py"
        )
        outputs.append((json.dumps(json_output).encode(), EMPTY_ERROR_MESSAGE))
    mocker.patch("agent.semgrep_agent._run_analysis", side_effect=outputs)

    for commit_hash in commits:
        test_agent.process(
            message.Message.from_data(
                "v3.asset.repository",
                data={
                    "repository_url": "https://github.com/org/repo.git",
                    "commit_hash": commit_hash,
                    "provider": "GITHUB",
                },
            )
        )

    assert len(agent_mock) == 2
    findings = [finding.data for finding in agent_mock]
    assert findings[0]["dna"] == findings[1]["dna"]
    for finding, commit_hash in zip(findings, commits):
        location = finding["vulnerability_location"]
        assert location["repository"]["commit_hash"] == commit_hash
        assert location["metadata"][0]["value"] == "api/users.py"
        assert f"repo_{commit_hash}" not in finding["dna"]
