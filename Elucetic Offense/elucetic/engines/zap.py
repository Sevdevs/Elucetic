"""OWASP ZAP as a scan engine: an active scan of the pages the crawler found.

The other web engines look for known weaknesses and exposed files. None of them
submits input to the site's own forms and parameters, so flaws in the site's own
code — SQL injection, cross-site scripting, and the like — go untested. That is
the gap this engine fills, and it is the one thing the coverage view keeps
calling "not checked".

It runs ZAP head-less through its Automation Framework:

  * the pages katana crawled are imported as the scan's starting points (so the
    active scan covers the real app, not just the home page);
  * the login the operator gave is added to every request (a ``replacer`` rule),
    so the logged-in surface is tested too;
  * ZAP active-scans the site and writes an XML report, which becomes findings.

An active scan submits attack payloads to the target, so it only runs when the
operator has ticked the intrusive-testing acknowledgement, exactly like Nuclei's
intrusive templates. The target is still bound to the signed engagement by the
scope check in the worker; this engine never widens it.
"""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import urlsplit

from ..webauth import split_header
from .base import LOGOUT, Engine, EngineContext, EngineResult, EngineSkip, FindingData

# riskcode in a ZAP report -> Elucetic severity. ZAP has no "critical"; its
# highest (3, "High") covers injection and the like, so it maps to high.
_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}
_SEMVER = re.compile(r"^\s*(\d+\.\d+\.\d+)\s*$", re.M)
# ZAP reports one alert per rule with every place it fired underneath; a scan
# of a handful of pages rarely has more, and this keeps one noisy rule from
# filling the database.
MAX_INSTANCES = 25


def _yaml_quote(value: str) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


class ZapEngine(Engine):
    id = "zap"
    name = "OWASP ZAP"
    binary = "zap.sh"
    category = "Active web scan"
    description = ("Submits test input to the forms and parameters the crawler found, to catch flaws in the site's "
                   "own code such as SQL injection and cross-site scripting. Attack traffic — needs permission.")
    homepage = "https://www.zaproxy.org/download/"
    stage = 3
    needs = ("httpx", "katana")
    needs_web = True
    version_args = ("-version",)
    # -version boots the JVM first, which takes a good ten seconds.
    version_timeout = 40.0
    # The Java runtime prints its own version first; take the standalone
    # semver line ZAP prints, not Java's.
    signature = _SEMVER

    def extract_version(self, output: str) -> str:
        found = _SEMVER.findall(output)
        return found[-1] if found else "unknown"

    def validate_options(self, options: dict) -> dict:
        def clamp(name, default, lo, hi):
            try:
                return max(lo, min(hi, int(options.get(name) or default)))
            except (TypeError, ValueError):
                return default
        return {
            "acknowledged": bool(options.get("acknowledged")),
            "max_scan_minutes": clamp("max_scan_minutes", 10, 1, 120),
            "max_rule_minutes": clamp("max_rule_minutes", 3, 1, 60),
            "spider_minutes": clamp("spider_minutes", 3, 0, 30),
            "max_targets": clamp("max_targets", 60, 1, 500),
        }

    def _plan(self, ctx: EngineContext, o: dict, urls: list[str], report_dir: Path) -> str:
        base = ctx.base_urls()[0]
        host = urlsplit(base).hostname or ctx.host
        # Stay on the one host, whatever port/scheme the crawl turned up.
        include = _yaml_quote(f"https?://{re.escape(host)}(:[0-9]+)?/.*")
        # Never let the spider or the active scan open a log-out link; it would
        # end the login and the rest of the scan would only see the sign-in page.
        logout = _yaml_quote(f"(?i).*{LOGOUT[4:]}.*")
        urls_yaml = "\n".join(f"        - {_yaml_quote(u)}" for u in urls)
        rules = ""
        for header in ctx.auth_headers:
            name, value = split_header(header)
            if name:
                rules += (f"      - description: auth\n        matchType: req_header\n"
                          f"        matchString: {_yaml_quote(name)}\n"
                          f"        replacementString: {_yaml_quote(value)}\n")
        replacer = f"  - type: replacer\n    rules:\n{rules}" if rules else ""
        spider = (f"  - type: spider\n    parameters:\n      context: scan\n"
                  f"      maxDuration: {o['spider_minutes']}\n      maxDepth: 8\n"
                  "  - type: passiveScan-wait\n    parameters:\n      maxDuration: 2\n") if o["spider_minutes"] else ""
        return f"""env:
  contexts:
    - name: scan
      urls:
        - {_yaml_quote(base)}
      includePaths:
        - {include}
      excludePaths:
        - {logout}
  parameters:
    failOnError: false
    progressToStdout: true
jobs:
{replacer}  - type: import
    parameters:
      type: url
      fileName: {_yaml_quote(str(report_dir / "urls.txt"))}
{spider}  - type: activeScan
    parameters:
      context: scan
      maxRuleDurationInMins: {o['max_rule_minutes']}
      maxScanDurationInMins: {o['max_scan_minutes']}
  - type: report
    parameters:
      template: traditional-xml
      reportDir: {_yaml_quote(str(report_dir))}
      reportFile: zap
"""

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        o = self.validate_options(ctx.options)
        if not o["acknowledged"]:
            raise EngineSkip("An active scan submits attack payloads to the target. Tick the intrusive-testing "
                             "acknowledgement on the scan to run it.")
        urls = ctx.web_targets(limit=o["max_targets"], by_path=True)
        if not urls:
            raise EngineSkip("No live web pages to scan.")
        (ctx.workdir / "urls.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
        (ctx.workdir / "plan.yaml").write_text(self._plan(ctx, o, urls, ctx.workdir), encoding="utf-8")
        home = ctx.workdir / "zaphome"
        home.mkdir(parents=True, exist_ok=True)
        return [str(exe), "-cmd", "-dir", str(home), "-silent", "-autorun", str(ctx.workdir / "plan.yaml")]

    def parse_progress(self, line: str):
        m = re.search(r"Job (\w+) (started|finished)", line)
        if m:
            return None, f"{m.group(1)} {m.group(2)}"
        return None

    def produced_valid_output(self, ctx: EngineContext) -> bool:
        # ZAP exits non-zero when the plan logs any error, even a harmless one,
        # so a finished report is the real sign the scan ran.
        return (ctx.workdir / "zap.xml").is_file()

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        import xml.etree.ElementTree as ET

        result = EngineResult()
        report = ctx.workdir / "zap.xml"
        if not report.is_file():
            return result
        try:
            root = ET.fromstring(report.read_text(encoding="utf-8", errors="replace"))
        except ET.ParseError:
            return result
        import html as _html

        def clean(text: str) -> str:
            # ZAP writes short HTML in these fields.
            return re.sub(r"<[^>]+>", "", _html.unescape(text or "")).strip()

        for item in root.iter("alertitem"):
            name = clean(item.findtext("alert") or item.findtext("name") or "")
            if not name:
                continue
            risk = (item.findtext("riskcode") or "0").strip()
            plugin = (item.findtext("pluginid") or "0").strip()
            instances = [clean(u.text) for u in item.iter("uri") if clean(u.text or "")]
            if not instances:
                instances = [ctx.base_urls()[0]]
            cwe = (item.findtext("cweid") or "").strip()
            evidence = "\n".join([
                clean(item.findtext("desc") or ""),
                "Seen at:", *instances[:MAX_INSTANCES],
                f"...and {len(instances) - MAX_INSTANCES} more" if len(instances) > MAX_INSTANCES else "",
            ]).strip()
            result.findings.append(FindingData(
                title=name,
                severity=_RISK.get(risk, "info"),
                target=urlsplit(instances[0]).hostname or ctx.host,
                check_id=f"zap:{plugin}",
                category="active",
                description=clean(item.findtext("solution") or ""),
                evidence=evidence,
                matched_at=instances[0],
                cve="",
                references=[r for r in [clean(item.findtext("reference") or "")] if r],
                severity_source=f"OWASP ZAP{f' · CWE-{cwe}' if cwe.isdigit() else ''}",
            ))
        return result
