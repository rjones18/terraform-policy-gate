import datetime as dt
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import policy_gate as pg  # noqa: E402

TODAY = dt.date(2026, 12, 8)


def finding(id="CKV_AWS_1", severity="HIGH", resource="aws_iam_policy.p"):
    return pg.Finding(source="checkov", id=id, severity=severity, resource=resource, file="main.tf", title="t")


class LoadConfigTest(unittest.TestCase):
    def test_defaults(self):
        cfg = pg.load_config(None, TODAY)
        self.assertEqual(cfg.fail_on, "HIGH")
        self.assertEqual(cfg.exceptions, [])

    def test_fail_on_is_case_insensitive(self):
        self.assertEqual(pg.load_config({"fail_on": "critical"}, TODAY).fail_on, "CRITICAL")

    def test_invalid_fail_on(self):
        with self.assertRaises(pg.ConfigError):
            pg.load_config({"fail_on": "SEVERE"}, TODAY)

    def test_exception_requires_reason_and_expiry(self):
        with self.assertRaisesRegex(pg.ConfigError, "reason, expires"):
            pg.load_config({"exceptions": [{"id": "CKV_AWS_1"}]}, TODAY)

    def test_exception_expiry_parsed_from_string_or_date(self):
        cfg = pg.load_config({"exceptions": [
            {"id": "A", "reason": "r", "expires": "2027-01-01"},
            {"id": "B", "reason": "r", "expires": dt.date(2027, 1, 1)},
        ]}, TODAY)
        self.assertEqual({e["expires"] for e in cfg.exceptions}, {dt.date(2027, 1, 1)})

    def test_exception_too_far_out_rejected(self):
        with self.assertRaisesRegex(pg.ConfigError, "more than 180 days"):
            pg.load_config({"exceptions": [{"id": "A", "reason": "r", "expires": "2027-12-31"}]}, TODAY)

    def test_max_exception_days_configurable(self):
        cfg = pg.load_config({"max_exception_days": 400,
                              "exceptions": [{"id": "A", "reason": "r", "expires": "2027-12-31"}]}, TODAY)
        self.assertEqual(len(cfg.exceptions), 1)

    def test_bad_override_severity(self):
        with self.assertRaises(pg.ConfigError):
            pg.load_config({"severity_overrides": {"CKV_AWS_1": "URGENT"}}, TODAY)


class EvaluateTest(unittest.TestCase):
    def cfg(self, **raw):
        return pg.load_config(raw, TODAY)

    def test_threshold_splits_blocking(self):
        r = pg.evaluate([finding(severity="HIGH"), finding(id="X", severity="MEDIUM")], self.cfg(), TODAY)
        self.assertEqual([f.id for f in r.blocking], ["CKV_AWS_1"])
        self.assertEqual([f.id for f in r.non_blocking], ["X"])

    def test_fail_on_none_never_blocks(self):
        r = pg.evaluate([finding(severity="CRITICAL")], self.cfg(fail_on="NONE"), TODAY)
        self.assertEqual(r.blocking, [])
        self.assertEqual(len(r.non_blocking), 1)

    def test_severity_override_applies_before_threshold(self):
        r = pg.evaluate([finding(severity="HIGH")], self.cfg(severity_overrides={"CKV_AWS_1": "LOW"}), TODAY)
        self.assertEqual(r.blocking, [])
        self.assertEqual(r.non_blocking[0].severity, "LOW")

    def test_skip_checks_drops_finding(self):
        r = pg.evaluate([finding()], self.cfg(skip_checks=["CKV_AWS_1"]), TODAY)
        self.assertEqual(r.blocking + r.non_blocking + r.excepted, [])

    def test_active_exception_suppresses(self):
        cfg = self.cfg(exceptions=[{"id": "CKV_AWS_1", "resource": "aws_iam_policy.p", "reason": "r", "expires": "2027-01-01"}])
        r = pg.evaluate([finding()], cfg, TODAY)
        self.assertEqual(r.blocking, [])
        self.assertEqual(len(r.excepted), 1)

    def test_exception_valid_through_expiry_day(self):
        cfg = self.cfg(exceptions=[{"id": "CKV_AWS_1", "reason": "r", "expires": TODAY.isoformat()}])
        self.assertEqual(len(pg.evaluate([finding()], cfg, TODAY).excepted), 1)

    def test_expired_exception_reinstates_and_flags(self):
        cfg = self.cfg(exceptions=[{"id": "CKV_AWS_1", "reason": "r", "expires": "2026-12-07"}])
        r = pg.evaluate([finding()], cfg, TODAY)
        self.assertEqual(len(r.blocking), 1)
        self.assertEqual(len(r.expired), 1)
        self.assertEqual(r.unused_exceptions, [])

    def test_exception_resource_glob(self):
        cfg = self.cfg(exceptions=[{"id": "CKV_AWS_1", "resource": "aws_iam_policy.*", "reason": "r", "expires": "2027-01-01"}])
        r = pg.evaluate([finding(resource="aws_iam_policy.a"), finding(resource="aws_iam_role.b")], cfg, TODAY)
        self.assertEqual([f.resource for f in r.excepted], ["aws_iam_policy.a"])
        self.assertEqual([f.resource for f in r.blocking], ["aws_iam_role.b"])

    def test_exception_without_resource_matches_all(self):
        cfg = self.cfg(exceptions=[{"id": "CKV_AWS_1", "reason": "r", "expires": "2027-01-01"}])
        r = pg.evaluate([finding(resource="a"), finding(resource="b")], cfg, TODAY)
        self.assertEqual(len(r.excepted), 2)

    def test_unused_exception_reported(self):
        cfg = self.cfg(exceptions=[{"id": "NOPE", "reason": "r", "expires": "2027-01-01"}])
        r = pg.evaluate([finding()], cfg, TODAY)
        self.assertEqual([e["id"] for e in r.unused_exceptions], ["NOPE"])

    def test_blocking_sorted_most_severe_first(self):
        r = pg.evaluate([finding(id="B", severity="HIGH"), finding(id="A", severity="CRITICAL")], self.cfg(), TODAY)
        self.assertEqual([f.id for f in r.blocking], ["A", "B"])


class ParseTest(unittest.TestCase):
    def test_parse_checkov_maps_severity_and_paths(self):
        data = {"summary": {"parsing_errors": 1}, "results": {
            "failed_checks": [
                {"check_id": "CKV_AWS_24", "check_name": "ssh", "file_path": "/main.tf",
                 "file_line_range": [3, 9], "resource": "aws_security_group.a", "guideline": "https://x"},
                {"check_id": "CKV_AWS_999", "check_name": "other", "file_path": "/main.tf",
                 "file_line_range": [1, 2], "resource": "aws_s3_bucket.b"},
            ],
            "skipped_checks": [{"check_id": "CKV_AWS_18", "resource": "aws_s3_bucket.b",
                                "check_result": {"suppress_comment": "logs bucket"}}],
        }}
        findings, meta = pg.parse_checkov(data, {"default": "MEDIUM", "checks": {"CKV_AWS_24": "CRITICAL"}}, "infra")
        self.assertEqual([(f.id, f.severity) for f in findings], [("CKV_AWS_24", "CRITICAL"), ("CKV_AWS_999", "MEDIUM")])
        self.assertEqual(findings[0].file, "infra/main.tf")
        self.assertEqual(findings[0].line, 3)
        self.assertEqual(meta["parsing_errors"], 1)
        self.assertEqual(meta["inline_skips"][0]["reason"], "logs bucket")

    def test_parse_checkov_handles_list_and_empty_summary(self):
        findings, _ = pg.parse_checkov([{"passed": 0, "failed": 0}], {})
        self.assertEqual(findings, [])

    def test_parse_conftest_reads_metadata(self):
        data = [{"filename": "Combined", "failures": [
            {"msg": "open", "metadata": {"id": "TPG006", "severity": "critical", "file": "sg.tf",
                                         "resource": "aws_security_group.db", "query": "data.tpg.network.deny"}}]}]
        [f] = pg.parse_conftest(data, ".")
        self.assertEqual((f.id, f.severity, f.file, f.resource, f.source), ("TPG006", "CRITICAL", "sg.tf", "aws_security_group.db", "opa"))

    def test_parse_conftest_no_failures(self):
        self.assertEqual(pg.parse_conftest([{"filename": "Combined", "failures": None}]), [])


class RenderTest(unittest.TestCase):
    def test_report_has_marker_and_escapes_pipes(self):
        cfg = pg.load_config({}, TODAY)
        f = finding()
        f.title = "a | b"
        md = pg.render_markdown(pg.evaluate([f], cfg, TODAY), cfg, {"today": TODAY}, ".")
        self.assertTrue(md.startswith("<!-- terraform-policy-gate:. -->"))
        self.assertIn("1 blocking finding", md)
        self.assertIn("a \\| b", md)

    def test_passing_report(self):
        cfg = pg.load_config({}, TODAY)
        md = pg.render_markdown(pg.evaluate([], cfg, TODAY), cfg, {"today": TODAY}, ".")
        self.assertIn("✅ Passed", md)


if __name__ == "__main__":
    unittest.main()
