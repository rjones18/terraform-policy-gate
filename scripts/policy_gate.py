#!/usr/bin/env python3
"""Gate a Terraform directory on Checkov + custom OPA/Rego policy findings.

Runs both scanners, normalizes their results into one finding format, applies
severity overrides and expiring risk exceptions from .policy-gate.yaml, then
writes a Markdown report and exits non-zero when anything at or above the
configured severity threshold remains.

Exit codes: 0 = passed, 1 = blocking findings, 2 = configuration or tool error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import yaml

SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {s: i for i, s in enumerate(SEVERITIES)}
FAIL_ON_CHOICES = SEVERITIES + ["NONE"]
SEVERITY_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
ROOT = Path(__file__).resolve().parent.parent
MARKER = "<!-- terraform-policy-gate"
MAX_TABLE_ROWS = 100


class ConfigError(Exception):
    pass


class ToolError(Exception):
    pass


@dataclass
class Finding:
    source: str  # "checkov" or "opa"
    id: str
    severity: str
    resource: str
    file: str
    title: str
    line: int | None = None
    guideline: str | None = None
    exception: dict | None = None  # the exception that suppressed it
    expired_exception: dict | None = None  # an exception that matched but has lapsed


@dataclass
class Config:
    fail_on: str = "HIGH"
    required_tags: list[str] | None = None
    sensitive_ports: list[int] | None = None
    skip_checks: list[str] = field(default_factory=list)
    severity_overrides: dict[str, str] = field(default_factory=dict)
    exceptions: list[dict] = field(default_factory=list)
    max_exception_days: int = 180


@dataclass
class Result:
    blocking: list[Finding]
    non_blocking: list[Finding]
    excepted: list[Finding]
    unused_exceptions: list[dict]

    @property
    def expired(self) -> list[Finding]:
        return [f for f in self.blocking + self.non_blocking if f.expired_exception]


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

def _severity(value, where: str) -> str:
    sev = str(value).upper()
    if sev not in RANK:
        raise ConfigError(f"{where}: severity must be one of {', '.join(SEVERITIES)}, got {value!r}")
    return sev


def _date(value, where: str) -> dt.date:
    if isinstance(value, dt.datetime):
        return value.date()
    if isinstance(value, dt.date):
        return value
    try:
        return dt.date.fromisoformat(str(value))
    except ValueError:
        raise ConfigError(f"{where}: expires must be a YYYY-MM-DD date, got {value!r}") from None


def load_config(raw: dict | None, today: dt.date) -> Config:
    raw = raw or {}
    cfg = Config()

    fail_on = str(raw.get("fail_on", cfg.fail_on)).upper()
    if fail_on not in FAIL_ON_CHOICES:
        raise ConfigError(f"fail_on must be one of {', '.join(FAIL_ON_CHOICES)}, got {fail_on!r}")
    cfg.fail_on = fail_on

    cfg.required_tags = raw.get("required_tags")
    cfg.sensitive_ports = raw.get("sensitive_ports")
    cfg.skip_checks = [str(c) for c in raw.get("skip_checks", [])]
    cfg.severity_overrides = {
        str(k): _severity(v, f"severity_overrides.{k}") for k, v in (raw.get("severity_overrides") or {}).items()
    }
    cfg.max_exception_days = int(raw.get("max_exception_days", cfg.max_exception_days))

    horizon = today + dt.timedelta(days=cfg.max_exception_days)
    for i, exc in enumerate(raw.get("exceptions") or []):
        where = f"exceptions[{i}]"
        missing = [k for k in ("id", "reason", "expires") if not exc.get(k)]
        if missing:
            raise ConfigError(f"{where}: missing required field(s): {', '.join(missing)}")
        expires = _date(exc["expires"], where)
        if expires > horizon:
            raise ConfigError(
                f"{where} ({exc['id']}): expires {expires} is more than {cfg.max_exception_days} days out. "
                "Exceptions must be revisited; pick an earlier date"
            )
        cfg.exceptions.append({**exc, "id": str(exc["id"]), "expires": expires})
    return cfg


# --------------------------------------------------------------------------- #
# Scanner output parsing
# --------------------------------------------------------------------------- #

def _join(display_dir: str, path: str) -> str:
    path = path.lstrip("/")
    return path if display_dir in ("", ".") else f"{display_dir.rstrip('/')}/{path}"


def parse_checkov(data, severity_map: dict, display_dir: str = ".") -> tuple[list[Finding], dict]:
    """Normalize Checkov JSON. Returns (findings, meta)."""
    reports = data if isinstance(data, list) else [data]
    default = severity_map.get("default", "MEDIUM")
    checks = severity_map.get("checks", {})
    findings, inline_skips, parsing_errors = [], [], 0
    for report in reports:
        if not isinstance(report, dict):
            continue
        parsing_errors += report.get("summary", {}).get("parsing_errors", 0)
        results = report.get("results", {})
        for c in results.get("failed_checks", []):
            line_range = c.get("file_line_range") or [None]
            findings.append(Finding(
                source="checkov",
                id=c["check_id"],
                severity=checks.get(c["check_id"], default),
                resource=c.get("resource", ""),
                file=_join(display_dir, c.get("file_path", "")),
                line=line_range[0],
                title=c.get("check_name", ""),
                guideline=c.get("guideline"),
            ))
        for c in results.get("skipped_checks", []):
            inline_skips.append({
                "id": c["check_id"],
                "resource": c.get("resource", ""),
                "reason": (c.get("check_result") or {}).get("suppress_comment", ""),
            })
    return findings, {"parsing_errors": parsing_errors, "inline_skips": inline_skips}


def parse_conftest(data, display_dir: str = ".") -> list[Finding]:
    findings = []
    for result in data or []:
        for failure in result.get("failures") or []:
            meta = failure.get("metadata") or {}
            findings.append(Finding(
                source="opa",
                id=meta.get("id", "OPA"),
                severity=str(meta.get("severity", "MEDIUM")).upper(),
                resource=meta.get("resource", ""),
                file=_join(display_dir, meta.get("file", result.get("filename", ""))),
                title=failure.get("msg", ""),
            ))
    return findings


# --------------------------------------------------------------------------- #
# Policy evaluation
# --------------------------------------------------------------------------- #

def _matches(exc: dict, f: Finding) -> bool:
    return exc["id"] == f.id and fnmatch.fnmatchcase(f.resource, str(exc.get("resource", "*")))


def evaluate(findings: list[Finding], cfg: Config, today: dt.date) -> Result:
    blocking, non_blocking, excepted = [], [], []
    used = set()
    threshold = None if cfg.fail_on == "NONE" else RANK[cfg.fail_on]

    for f in findings:
        if f.id in cfg.skip_checks:
            continue
        f.severity = cfg.severity_overrides.get(f.id, f.severity)

        for i, exc in enumerate(cfg.exceptions):
            if not _matches(exc, f):
                continue
            used.add(i)
            if exc["expires"] >= today:
                f.exception = exc
                break
            f.expired_exception = exc

        if f.exception:
            excepted.append(f)
        elif threshold is not None and RANK[f.severity] >= threshold:
            blocking.append(f)
        else:
            non_blocking.append(f)

    order = lambda f: (-RANK[f.severity], f.id, f.file, f.resource)  # noqa: E731
    unused = [e for i, e in enumerate(cfg.exceptions) if i not in used]
    return Result(sorted(blocking, key=order), sorted(non_blocking, key=order), sorted(excepted, key=order), unused)


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def marker(target: str) -> str:
    """Hidden HTML comment that lets the action find and update its own PR comment."""
    return f"{MARKER}:{target} -->"


def _cell(text) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ")


def _check_ref(f: Finding) -> str:
    return f"[`{f.id}`]({f.guideline})" if f.guideline else f"`{f.id}`"


def _location(f: Finding) -> str:
    return f"`{f.file}:{f.line}`" if f.line else f"`{f.file}`"


def _findings_table(findings: list[Finding]) -> list[str]:
    lines = ["| Severity | Check | Resource | Location | Details |", "|---|---|---|---|---|"]
    for f in findings[:MAX_TABLE_ROWS]:
        detail = f.title
        if f.expired_exception:
            detail += f" ⚠️ *exception expired {f.expired_exception['expires']}*"
        lines.append(
            f"| {SEVERITY_ICON[f.severity]} {f.severity} | {_check_ref(f)} | `{_cell(f.resource)}` "
            f"| {_location(f)} | {_cell(detail)} |"
        )
    if len(findings) > MAX_TABLE_ROWS:
        lines.append(f"\n_…and {len(findings) - MAX_TABLE_ROWS} more. See the job summary or JSON output._")
    return lines


def render_markdown(result: Result, cfg: Config, meta: dict, target: str) -> str:
    n_block = len(result.blocking)
    status = f"❌ {n_block} blocking finding{'s' * (n_block != 1)}" if n_block else "✅ Passed"
    threshold = "report-only (nothing blocks)" if cfg.fail_on == "NONE" else f"blocks on **{cfg.fail_on}** and above"
    out = [marker(target), f"## Terraform Policy Gate: {status}", "", f"`{target}` · {threshold}", ""]

    out += ["| Severity | Blocking | Non-blocking | Excepted |", "|---|---|---|---|"]
    for sev in reversed(SEVERITIES):
        counts = [sum(f.severity == sev for f in group)
                  for group in (result.blocking, result.non_blocking, result.excepted)]
        out.append(f"| {SEVERITY_ICON[sev]} {sev} | " + " | ".join(str(c) if c else "–" for c in counts) + " |")
    out.append("")

    if meta.get("parsing_errors"):
        out += [f"> [!WARNING]\n> Checkov could not parse {meta['parsing_errors']} file(s); results may be incomplete.", ""]

    if result.expired:
        out += ["> [!WARNING]",
                f"> {len(result.expired)} finding(s) had a risk exception that has **expired** and are enforced again. "
                "Fix them or renew the exception with a new review.", ""]

    if result.blocking:
        out += ["### Blocking findings", ""] + _findings_table(result.blocking) + [""]

    if result.non_blocking:
        out += [f"<details><summary>{len(result.non_blocking)} non-blocking finding(s)</summary>", ""]
        out += _findings_table(result.non_blocking) + ["", "</details>", ""]

    if result.excepted:
        out += ["### Accepted risks", "", "| Check | Resource | Reason | Ticket | Expires |", "|---|---|---|---|---|"]
        for f in result.excepted[:MAX_TABLE_ROWS]:
            e = f.exception
            days = (e["expires"] - meta["today"]).days
            out.append(f"| {_check_ref(f)} | `{_cell(f.resource)}` | {_cell(e['reason'])} "
                       f"| {_cell(e.get('ticket', '–'))} | {e['expires']} ({days}d) |")
        out.append("")

    if result.unused_exceptions:
        out += ["<details><summary>🧹 Unused exceptions (safe to remove)</summary>", ""]
        out += [f"- `{e['id']}` on `{e.get('resource', '*')}` (expires {e['expires']})" for e in result.unused_exceptions]
        out += ["", "</details>", ""]

    if meta.get("inline_skips"):
        out += [f"<details><summary>🔕 {len(meta['inline_skips'])} inline <code>checkov:skip</code> "
                "suppression(s) (these never expire; prefer .policy-gate.yaml exceptions)</summary>", ""]
        out += [f"- `{s['id']}` on `{s['resource']}`: {s['reason'] or '_no reason given_'}" for s in meta["inline_skips"]]
        out += ["", "</details>", ""]

    if result.blocking:
        out += ["<sub>Accepting a risk instead? Add an entry under <code>exceptions:</code> in "
                "<code>.policy-gate.yaml</code> with <code>id</code>, <code>resource</code>, "
                "<code>reason</code> and <code>expires</code>.</sub>"]
    return "\n".join(out).rstrip() + "\n"


def render_error(message: str, target: str) -> str:
    return f"{marker(target)}\n## Terraform Policy Gate: ⚠️ Error\n\n`{target}`\n\n```\n{message}\n```\n"


def to_json(result: Result, cfg: Config) -> dict:
    def ser(f: Finding) -> dict:
        d = {k: v for k, v in vars(f).items() if k not in ("exception", "expired_exception")}
        if f.exception:
            d["exception"] = {**f.exception, "expires": str(f.exception["expires"])}
        if f.expired_exception:
            d["expired_exception"] = {**f.expired_exception, "expires": str(f.expired_exception["expires"])}
        return d

    return {
        "passed": not result.blocking,
        "fail_on": cfg.fail_on,
        "blocking": [ser(f) for f in result.blocking],
        "non_blocking": [ser(f) for f in result.non_blocking],
        "excepted": [ser(f) for f in result.excepted],
        "unused_exceptions": [{**e, "expires": str(e["expires"])} for e in result.unused_exceptions],
    }


# --------------------------------------------------------------------------- #
# Scanner execution
# --------------------------------------------------------------------------- #

def terraform_files(directory: Path) -> list[str]:
    return sorted(
        str(p.relative_to(directory))
        for p in directory.rglob("*.tf")
        if ".terraform" not in p.relative_to(directory).parts
    )


def run_checkov(directory: Path, binary: str):
    cmd = [binary, "-d", str(directory), "--framework", "terraform", "-o", "json",
           "--quiet", "--soft-fail", "--skip-path", r"\.terraform"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise ToolError(f"checkov failed (exit {proc.returncode}):\n{proc.stderr.strip()[-2000:]}") from None


def run_conftest(directory: Path, files: list[str], binary: str, policies: Path, cfg: Config):
    gate_data = {k: v for k, v in (("required_tags", cfg.required_tags),
                                   ("sensitive_ports", cfg.sensitive_ports)) if v is not None}
    with tempfile.TemporaryDirectory() as tmp:
        data_file = Path(tmp) / "policy_gate.json"
        data_file.write_text(json.dumps({"policy_gate": gate_data}))
        cmd = [binary, "test", "--parser", "hcl2", "--combine", "--all-namespaces", "--no-color",
               "-p", str(policies), "--data", str(data_file), "-o", "json", *files]
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=directory)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        raise ToolError(f"conftest failed (exit {proc.returncode}):\n{proc.stderr.strip()[-2000:]}") from None


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _escape_command(value: str, prop: bool = False) -> str:
    value = str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def _write_github(report: str, result: Result | None) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true" and result is not None:
        for f in result.blocking:
            props = f"file={_escape_command(f.file, True)},line={f.line or 1},title={_escape_command(f'{f.severity} {f.id}', True)}"
            print(f"::error {props}::{_escape_command(f'{f.resource}: {f.title}')}")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as fh:
            fh.write(report)
    if (output := os.environ.get("GITHUB_OUTPUT")) and result is not None:
        with open(output, "a") as fh:
            fh.write(f"blocking={len(result.blocking)}\n")
            fh.write(f"total={len(result.blocking) + len(result.non_blocking)}\n")
            fh.write(f"excepted={len(result.excepted)}\n")
            fh.write(f"result={'fail' if result.blocking else 'pass'}\n")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--dir", default=".", help="Terraform directory to scan")
    p.add_argument("--config", help="Path to .policy-gate.yaml (default: <dir>/.policy-gate.yaml if present)")
    p.add_argument("--fail-on", choices=FAIL_ON_CHOICES, help="Override fail_on from the config")
    p.add_argument("--policies", default=str(ROOT / "policies"))
    p.add_argument("--severity-map", default=str(ROOT / "config" / "checkov-severity.yaml"))
    p.add_argument("--report", default="policy-gate-report.md", help="Where to write the Markdown report")
    p.add_argument("--json", help="Also write machine-readable results here")
    p.add_argument("--checkov", default="checkov")
    p.add_argument("--conftest", default="conftest")
    p.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today(), help=argparse.SUPPRESS)
    args = p.parse_args(argv)

    directory = Path(args.dir).resolve()
    target = args.dir
    config_path = Path(args.config) if args.config else directory / ".policy-gate.yaml"

    try:
        raw = yaml.safe_load(config_path.read_text()) if config_path.exists() else {}
        if args.config and not config_path.exists():
            raise ConfigError(f"config file not found: {config_path}")
        cfg = load_config(raw, args.today)
        if args.fail_on:
            cfg.fail_on = args.fail_on
        severity_map = yaml.safe_load(Path(args.severity_map).read_text())

        files = terraform_files(directory)
        if not files:
            raise ConfigError(f"no .tf files found under {target}")
        findings, meta = parse_checkov(run_checkov(directory, args.checkov), severity_map, target)
        findings += parse_conftest(run_conftest(directory, files, args.conftest, Path(args.policies), cfg), target)
    except (ConfigError, ToolError, yaml.YAMLError) as e:
        report = render_error(str(e), target)
        Path(args.report).write_text(report)
        _write_github(report, None)
        print(report, file=sys.stderr)
        return 2

    result = evaluate(findings, cfg, args.today)
    report = render_markdown(result, cfg, {**meta, "today": args.today}, target)
    Path(args.report).write_text(report)
    if args.json:
        Path(args.json).write_text(json.dumps(to_json(result, cfg), indent=2))
    _write_github(report, result)
    print(report)
    return 1 if result.blocking else 0


if __name__ == "__main__":
    sys.exit(main())
