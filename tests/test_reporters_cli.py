import json
import unittest
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from linwarden.cli import main
from linwarden.collectors import collect_host_snapshot
from linwarden.config import apply_config, load_config
from linwarden.reporters import render_json, render_markdown, render_sarif
from linwarden.rules import evaluate_snapshot

FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "linux-root"
CONTAINER_RUNTIME_FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "container-runtime-root"
FIXTURE_CONFIG = Path(__file__).parent / "fixtures" / "linwarden.json"
REPORT_SCHEMA = Path(__file__).resolve().parents[1] / "schemas" / "report.schema.json"
SUPPORTED_SCHEMA_KEYS = {
    "$defs",
    "$id",
    "$ref",
    "$schema",
    "additionalProperties",
    "const",
    "enum",
    "items",
    "maximum",
    "minimum",
    "properties",
    "required",
    "title",
    "type",
}


def _assert_schema_valid(testcase: unittest.TestCase, payload: object, schema: dict[str, object]) -> None:
    _assert_schema_uses_supported_keywords(testcase, schema)
    _validate_schema_value(testcase, payload, schema, schema, "$")


def _assert_schema_uses_supported_keywords(
    testcase: unittest.TestCase,
    schema: dict[str, object],
    path: str = "$",
) -> None:
    unsupported_keys = set(schema) - SUPPORTED_SCHEMA_KEYS
    testcase.assertFalse(unsupported_keys, f"{path}: unsupported schema keywords {sorted(unsupported_keys)}")

    defs = schema.get("$defs", {})
    if isinstance(defs, dict):
        for key, nested_schema in defs.items():
            if isinstance(nested_schema, dict):
                _assert_schema_uses_supported_keywords(testcase, nested_schema, f"{path}.$defs.{key}")

    properties = schema.get("properties", {})
    if isinstance(properties, dict):
        for key, nested_schema in properties.items():
            if isinstance(nested_schema, dict):
                _assert_schema_uses_supported_keywords(testcase, nested_schema, f"{path}.properties.{key}")

    items = schema.get("items")
    if isinstance(items, dict):
        _assert_schema_uses_supported_keywords(testcase, items, f"{path}.items")

    additional_properties = schema.get("additionalProperties")
    if isinstance(additional_properties, dict):
        _assert_schema_uses_supported_keywords(testcase, additional_properties, f"{path}.additionalProperties")


def _validate_schema_value(
    testcase: unittest.TestCase,
    value: object,
    schema: dict[str, object],
    root_schema: dict[str, object],
    path: str,
) -> None:
    ref = schema.get("$ref")
    if isinstance(ref, str):
        schema = _schema_ref(root_schema, ref)

    if "const" in schema:
        testcase.assertEqual(value, schema["const"], path)

    enum = schema.get("enum")
    if isinstance(enum, list):
        testcase.assertIn(value, enum, path)

    expected_type = schema.get("type")
    if expected_type is not None:
        allowed_types = expected_type if isinstance(expected_type, list) else [expected_type]
        testcase.assertTrue(_matches_json_type(value, allowed_types), f"{path}: expected {allowed_types}")

    if isinstance(value, dict):
        required = schema.get("required", [])
        if isinstance(required, list):
            testcase.assertTrue(set(required).issubset(value), f"{path}: missing required keys")
        properties = schema.get("properties", {})
        if isinstance(properties, dict):
            for key, property_schema in properties.items():
                if key in value and isinstance(property_schema, dict):
                    _validate_schema_value(testcase, value[key], property_schema, root_schema, f"{path}.{key}")
            additional_properties = schema.get("additionalProperties", True)
            extra_keys = set(value) - set(properties)
            if additional_properties is False:
                testcase.assertFalse(extra_keys, f"{path}: unexpected keys {sorted(extra_keys)}")
            elif isinstance(additional_properties, dict):
                for key in extra_keys:
                    _validate_schema_value(
                        testcase,
                        value[key],
                        additional_properties,
                        root_schema,
                        f"{path}.{key}",
                    )

    if isinstance(value, list):
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for index, item in enumerate(value):
                _validate_schema_value(testcase, item, item_schema, root_schema, f"{path}[{index}]")

    minimum = schema.get("minimum")
    if isinstance(minimum, (int, float)) and isinstance(value, (int, float)) and not isinstance(value, bool):
        testcase.assertGreaterEqual(value, minimum, path)
    maximum = schema.get("maximum")
    if isinstance(maximum, (int, float)) and isinstance(value, (int, float)) and not isinstance(value, bool):
        testcase.assertLessEqual(value, maximum, path)


def _schema_ref(root_schema: dict[str, object], ref: str) -> dict[str, object]:
    if not ref.startswith("#/"):
        raise AssertionError(f"unsupported schema ref: {ref}")
    current: object = root_schema
    for part in ref[2:].split("/"):
        if not isinstance(current, dict):
            raise AssertionError(f"invalid schema ref: {ref}")
        current = current[part]
    if not isinstance(current, dict):
        raise AssertionError(f"invalid schema ref: {ref}")
    return current


def _matches_json_type(value: object, allowed_types: list[object]) -> bool:
    for expected in allowed_types:
        if expected == "null" and value is None:
            return True
        if expected == "object" and isinstance(value, dict):
            return True
        if expected == "array" and isinstance(value, list):
            return True
        if expected == "string" and isinstance(value, str):
            return True
        if expected == "boolean" and isinstance(value, bool):
            return True
        if expected == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if expected == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
    return False


class ReporterAndCliTests(unittest.TestCase):
    def test_renders_json_report_with_stable_schema(self) -> None:
        snapshot = collect_host_snapshot(
            root=FIXTURE_ROOT,
            proc_root=FIXTURE_ROOT / "proc",
            etc_root=FIXTURE_ROOT / "etc",
        )
        payload = json.loads(render_json(snapshot, evaluate_snapshot(snapshot)))

        self.assertEqual(payload["schema_version"], "1.9")
        self.assertEqual(payload["host"]["hostname"], "fixture-box")
        self.assertEqual(payload["host"]["sshd_match_context"], [])
        self.assertEqual(payload["host"]["package_status"]["metadata_source"], "not found")
        self.assertEqual(payload["host"]["bridge_interfaces"], [])
        self.assertEqual(payload["host"]["package_vulnerabilities"], [])
        self.assertEqual(payload["host"]["systemd_service_exposures"], [])
        self.assertEqual(payload["host"]["container_runtime_signals"], [])
        self.assertEqual(payload["summary"]["score"], 0)
        self.assertEqual(payload["findings"][0]["rule_id"], "LNX-SSH-001")
        self.assertEqual(payload["suppressed_findings"], [])

    def test_json_report_schema_artifact_matches_renderer_contract(self) -> None:
        snapshot = collect_host_snapshot(
            root=FIXTURE_ROOT,
            proc_root=FIXTURE_ROOT / "proc",
            etc_root=FIXTURE_ROOT / "etc",
        )
        payload = json.loads(render_json(snapshot, evaluate_snapshot(snapshot)))
        schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))

        self.assertEqual(
            schema["$id"],
            "https://raw.githubusercontent.com/kingkyylian/linwarden/main/schemas/report.schema.json",
        )
        self.assertEqual(schema["properties"]["schema_version"]["const"], payload["schema_version"])
        self.assertEqual(
            set(schema["required"]),
            {"schema_version", "host", "summary", "findings", "suppressed_findings"},
        )
        self.assertEqual(
            set(schema["$defs"]["host"]["required"]),
            set(payload["host"]),
        )
        self.assertEqual(schema["$defs"]["summary"]["required"], ["total", "by_severity", "score"])

    def test_renders_systemd_socket_exposure_listen_stream_in_json(self) -> None:
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            etc = root / "etc"
            unit_dir = root / "usr" / "lib" / "systemd" / "system"
            wants_dir = etc / "systemd" / "system" / "sockets.target.wants"
            unit_dir.mkdir(parents=True)
            wants_dir.mkdir(parents=True)
            (etc / "os-release").write_text('ID="debian"\n', encoding="utf-8")
            unit = unit_dir / "fixture-api.socket"
            unit.write_text("[Socket]\nListenStream=0.0.0.0:9000\n", encoding="utf-8")
            (wants_dir / "fixture-api.socket").symlink_to("/usr/lib/systemd/system/fixture-api.socket")

            snapshot = collect_host_snapshot(root=root, proc_root=root / "proc", etc_root=etc)

        payload = json.loads(render_json(snapshot, evaluate_snapshot(snapshot)))
        schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
        exposure = payload["host"]["systemd_service_exposures"][0]

        self.assertEqual(exposure["name"], "fixture-api.socket")
        self.assertEqual(exposure["bind"], "0.0.0.0")
        self.assertEqual(exposure["listen_stream"], "0.0.0.0:9000")
        self.assertEqual(exposure["exec_start"], "")
        self.assertEqual(set(schema["$defs"]["systemd_service_exposure"]["required"]), set(exposure))
        self.assertIn("LNX-SVC-001", {finding["rule_id"] for finding in payload["findings"]})

    def test_renders_markdown_report_for_github_artifacts(self) -> None:
        snapshot = collect_host_snapshot(
            root=FIXTURE_ROOT,
            proc_root=FIXTURE_ROOT / "proc",
            etc_root=FIXTURE_ROOT / "etc",
        )
        report = render_markdown(snapshot, evaluate_snapshot(snapshot))

        self.assertIn("# Linwarden Report", report)
        self.assertIn("| Severity | Rule | Title | Evidence |", report)
        self.assertIn("LNX-SSH-001", report)

    def test_renders_sarif_report_for_github_code_scanning(self) -> None:
        snapshot = collect_host_snapshot(
            root=FIXTURE_ROOT,
            proc_root=FIXTURE_ROOT / "proc",
            etc_root=FIXTURE_ROOT / "etc",
        )
        payload = json.loads(render_sarif(snapshot, evaluate_snapshot(snapshot)))

        self.assertEqual(payload["version"], "2.1.0")
        self.assertEqual(payload["runs"][0]["tool"]["driver"]["name"], "Linwarden")
        self.assertEqual(payload["runs"][0]["results"][0]["ruleId"], "LNX-SSH-001")
        self.assertEqual(payload["runs"][0]["results"][0]["level"], "error")
        self.assertEqual(
            payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "docs/rules.md",
        )

    def test_renders_container_runtime_signals_in_json_and_sarif(self) -> None:
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            etc = root / "etc"
            docker_config = etc / "docker" / "daemon.json"
            docker_config.parent.mkdir(parents=True)
            (etc / "os-release").write_text('ID="debian"\n', encoding="utf-8")
            docker_config.write_text('{"hosts": ["tcp://0.0.0.0:2375"]}\n', encoding="utf-8")

            snapshot = collect_host_snapshot(root=root, proc_root=root / "proc", etc_root=etc)

        findings = evaluate_snapshot(snapshot)
        json_payload = json.loads(render_json(snapshot, findings))
        sarif_payload = json.loads(render_sarif(snapshot, findings))

        self.assertEqual(json_payload["host"]["container_runtime_signals"][0]["runtime"], "docker")
        self.assertIn("LNX-CTR-001", {finding["rule_id"] for finding in json_payload["findings"]})
        self.assertIn("LNX-CTR-001", {result["ruleId"] for result in sarif_payload["runs"][0]["results"]})

    def test_json_report_schema_constrains_public_value_sets(self) -> None:
        schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
        defs = schema["$defs"]

        self.assertEqual(defs["package_manager"]["enum"], ["apt", "dnf", "pacman", "apk", "unknown"])
        self.assertEqual(defs["firewall_provider"]["enum"], ["ufw", "firewalld", "nftables", "unknown"])
        self.assertEqual(defs["container_runtime"]["enum"], ["docker", "podman"])
        self.assertEqual(
            defs["container_runtime_signal_name"]["enum"],
            ["tcp_api", "docker_group_members", "userns_remap_disabled"],
        )
        self.assertEqual(defs["package_status"]["properties"]["manager"]["$ref"], "#/$defs/package_manager")
        self.assertEqual(defs["firewall_status"]["properties"]["provider"]["$ref"], "#/$defs/firewall_provider")
        self.assertEqual(
            defs["container_runtime_signal"]["properties"]["runtime"]["$ref"],
            "#/$defs/container_runtime",
        )
        self.assertEqual(
            defs["container_runtime_signal"]["properties"]["signal"]["$ref"],
            "#/$defs/container_runtime_signal_name",
        )

    def test_validates_rendered_json_report_with_container_runtime_signals_against_schema(self) -> None:
        snapshot = collect_host_snapshot(
            root=CONTAINER_RUNTIME_FIXTURE_ROOT,
            proc_root=CONTAINER_RUNTIME_FIXTURE_ROOT / "proc",
            etc_root=CONTAINER_RUNTIME_FIXTURE_ROOT / "etc",
        )
        payload = json.loads(render_json(snapshot, evaluate_snapshot(snapshot)))
        schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))

        self.assertEqual(payload["host"]["hostname"], "container-runtime-fixture")
        self.assertEqual(payload["host"]["kernel_release"], "6.8.7-container-fixture")
        self.assertGreaterEqual(len(payload["host"]["container_runtime_signals"]), 3)
        _assert_schema_valid(self, payload, schema)

    def test_renders_configured_suppressions_transparently(self) -> None:
        snapshot = collect_host_snapshot(
            root=FIXTURE_ROOT,
            proc_root=FIXTURE_ROOT / "proc",
            etc_root=FIXTURE_ROOT / "etc",
        )
        result = apply_config(evaluate_snapshot(snapshot), load_config(FIXTURE_CONFIG))
        payload = json.loads(
            render_json(
                snapshot,
                result.active_findings,
                suppressed_findings=result.suppressed_findings,
            )
        )

        self.assertNotIn("LNX-SSH-002", {finding["rule_id"] for finding in payload["findings"]})
        self.assertIn("LNX-SSH-002", {finding["rule_id"] for finding in payload["suppressed_findings"]})
        self.assertEqual(payload["summary"]["total"], 13)

    def test_cli_returns_failure_code_when_threshold_is_met(self) -> None:
        out = StringIO()
        err = StringIO()

        exit_code = main(
            [
                "scan",
                "--root",
                str(FIXTURE_ROOT),
                "--format",
                "json",
                "--fail-on",
                "high",
            ],
            stdout=out,
            stderr=err,
        )

        self.assertEqual(exit_code, 2)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(json.loads(out.getvalue())["summary"]["by_severity"]["high"], 7)

    def test_cli_lists_profile_catalog_as_json(self) -> None:
        out = StringIO()
        err = StringIO()

        exit_code = main(["profiles", "--format", "json"], stdout=out, stderr=err)

        payload = json.loads(out.getvalue())
        profiles = {profile["name"]: profile for profile in payload["profiles"]}
        self.assertEqual(exit_code, 0)
        self.assertEqual(err.getvalue(), "")
        self.assertIn("server", profiles)
        self.assertIn("workstation", profiles)
        self.assertIn("router", profiles)
        self.assertIn("container", profiles)
        self.assertEqual(profiles["server"]["suppressed_rules"], [])
        self.assertIn(
            "LNX-NET-007",
            {rule["rule_id"] for rule in profiles["router"]["suppressed_rules"]},
        )
        self.assertIn(
            "LNX-KRN-002",
            {rule["rule_id"] for rule in profiles["container"]["suppressed_rules"]},
        )
        self.assertIn("routes traffic", profiles["router"]["description"])

    def test_cli_can_use_effective_sshd_config(self) -> None:
        with TemporaryDirectory() as temp_dir:
            fake_sshd = Path(temp_dir) / "sshd"
            fake_sshd.write_text(
                "\n".join(
                    [
                        "#!/bin/sh",
                        (
                            "printf '%s\\n' 'permitrootlogin no' 'passwordauthentication no' "
                            "'permitemptypasswords no' 'maxauthtries 6' 'allowtcpforwarding yes'"
                        ),
                    ]
                ),
                encoding="utf-8",
            )
            fake_sshd.chmod(0o755)
            out = StringIO()
            err = StringIO()

            exit_code = main(
                [
                    "scan",
                    "--root",
                    str(FIXTURE_ROOT),
                    "--sshd-mode",
                    "effective",
                    "--sshd-binary",
                    str(fake_sshd),
                    "--sshd-match",
                    "user=deploy",
                    "--sshd-match",
                    "addr=198.51.100.4",
                    "--format",
                    "json",
                    "--fail-on",
                    "critical",
                ],
                stdout=out,
                stderr=err,
            )

        payload = json.loads(out.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(payload["host"]["sshd_source"], "effective")
        self.assertEqual(payload["host"]["sshd_match_context"], ["user=deploy", "addr=198.51.100.4"])
        self.assertNotIn("LNX-SSH-001", {finding["rule_id"] for finding in payload["findings"]})
        self.assertIn("LNX-SSH-004", {finding["rule_id"] for finding in payload["findings"]})
        self.assertIn("LNX-SSH-005", {finding["rule_id"] for finding in payload["findings"]})

    def test_cli_accepts_local_package_vulnerability_feed(self) -> None:
        out = StringIO()
        err = StringIO()
        feed = Path(__file__).parent / "fixtures" / "vulnerability-feed.json"

        exit_code = main(
            [
                "scan",
                "--root",
                str(FIXTURE_ROOT),
                "--vulnerability-feed",
                str(feed),
                "--format",
                "json",
                "--fail-on",
                "critical",
            ],
            stdout=out,
            stderr=err,
        )

        payload = json.loads(out.getvalue())
        self.assertEqual(exit_code, 2)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(len(payload["host"]["package_vulnerabilities"]), 2)
        self.assertIn("LNX-PKG-004", {finding["rule_id"] for finding in payload["findings"]})

    def test_cli_accepts_trivy_package_vulnerability_feed(self) -> None:
        out = StringIO()
        err = StringIO()
        feed = Path(__file__).parent / "fixtures" / "trivy-vulnerability-report.json"

        exit_code = main(
            [
                "scan",
                "--root",
                str(FIXTURE_ROOT),
                "--vulnerability-feed",
                str(feed),
                "--vulnerability-feed-format",
                "trivy",
                "--format",
                "json",
                "--fail-on",
                "critical",
            ],
            stdout=out,
            stderr=err,
        )

        payload = json.loads(out.getvalue())
        self.assertEqual(exit_code, 2)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(len(payload["host"]["package_vulnerabilities"]), 2)
        self.assertIn(
            "CVE-2026-1001",
            {finding["vulnerability_id"] for finding in payload["host"]["package_vulnerabilities"]},
        )
        self.assertIn("LNX-PKG-004", {finding["rule_id"] for finding in payload["findings"]})

    def test_cli_accepts_grype_package_vulnerability_feed(self) -> None:
        out = StringIO()
        err = StringIO()
        feed = Path(__file__).parent / "fixtures" / "grype-vulnerability-report.json"

        exit_code = main(
            [
                "scan",
                "--root",
                str(FIXTURE_ROOT),
                "--vulnerability-feed",
                str(feed),
                "--vulnerability-feed-format",
                "grype",
                "--format",
                "json",
                "--fail-on",
                "critical",
            ],
            stdout=out,
            stderr=err,
        )

        payload = json.loads(out.getvalue())
        self.assertEqual(exit_code, 2)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(len(payload["host"]["package_vulnerabilities"]), 2)
        self.assertIn(
            "CVE-2026-2001",
            {finding["vulnerability_id"] for finding in payload["host"]["package_vulnerabilities"]},
        )
        self.assertNotIn(
            "CVE-2026-IGNORED",
            {finding["vulnerability_id"] for finding in payload["host"]["package_vulnerabilities"]},
        )

    def test_cli_accepts_osv_package_vulnerability_feed(self) -> None:
        out = StringIO()
        err = StringIO()
        feed = Path(__file__).parent / "fixtures" / "osv-vulnerability-report.json"

        exit_code = main(
            [
                "scan",
                "--root",
                str(FIXTURE_ROOT),
                "--vulnerability-feed",
                str(feed),
                "--vulnerability-feed-format",
                "osv",
                "--format",
                "json",
                "--fail-on",
                "critical",
            ],
            stdout=out,
            stderr=err,
        )

        payload = json.loads(out.getvalue())
        self.assertEqual(exit_code, 2)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(len(payload["host"]["package_vulnerabilities"]), 2)
        self.assertIn(
            "GHSA-2026-3001",
            {finding["vulnerability_id"] for finding in payload["host"]["package_vulnerabilities"]},
        )
        self.assertIn("LNX-PKG-004", {finding["rule_id"] for finding in payload["findings"]})

    def test_cli_rejects_invalid_local_package_vulnerability_feed(self) -> None:
        out = StringIO()
        err = StringIO()
        feed = Path(__file__).parent / "fixtures" / "invalid-vulnerability-feed.json"

        exit_code = main(
            [
                "scan",
                "--root",
                str(FIXTURE_ROOT),
                "--vulnerability-feed",
                str(feed),
                "--format",
                "json",
            ],
            stdout=out,
            stderr=err,
        )

        self.assertEqual(exit_code, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("vulnerability feed", err.getvalue())

    def test_cli_applies_config_and_outputs_sarif(self) -> None:
        out = StringIO()
        err = StringIO()

        exit_code = main(
            [
                "scan",
                "--root",
                str(FIXTURE_ROOT),
                "--config",
                str(FIXTURE_CONFIG),
                "--format",
                "sarif",
                "--fail-on",
                "critical",
            ],
            stdout=out,
            stderr=err,
        )

        payload = json.loads(out.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(payload["runs"][0]["results"][0]["ruleId"], "LNX-SSH-001")
        self.assertNotIn(
            "LNX-SSH-002",
            {result["ruleId"] for result in payload["runs"][0]["results"]},
        )

    def test_vulnerability_feed_contract_is_documented(self) -> None:
        text = Path("docs/package-vulnerability-feed.md").read_text(encoding="utf-8")

        self.assertIn('"version": 1', text)
        self.assertIn('"vulnerabilities"', text)
        self.assertIn("--vulnerability-feed", text)
        self.assertIn("--vulnerability-feed-format trivy", text)
        self.assertIn("--vulnerability-feed-format grype", text)
        self.assertIn("--vulnerability-feed-format osv", text)
        self.assertIn("OSV Scanner JSON Mapping", text)


if __name__ == "__main__":
    unittest.main()
