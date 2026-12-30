"""sslyze: TLS configuration and certificate checks.

Installed with pip into Elucetic's own environment, so its console script is on
PATH when the worker runs. The JSON schema is large and version-dependent, so
every field access here is defensive: a shape we don't recognise yields no
finding rather than an error."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from .base import AssetData, Engine, EngineContext, EngineResult, EngineSkip, FindingData

# Protocol -> (severity, explanation) for protocols that shouldn't be accepted.
_WEAK_PROTOCOLS = {
    "ssl_2_0": ("critical", "SSL 2.0 is accepted. It is badly broken and must be disabled."),
    "ssl_3_0": ("high", "SSL 3.0 is accepted (POODLE). It should be disabled."),
    "tls_1_0": ("medium", "TLS 1.0 is accepted. It is deprecated; disable it and require TLS 1.2+."),
    "tls_1_1": ("medium", "TLS 1.1 is accepted. It is deprecated; disable it and require TLS 1.2+."),
}

_PROTOCOL_LABELS = {"ssl_2_0": "SSL 2.0", "ssl_3_0": "SSL 3.0", "tls_1_0": "TLS 1.0", "tls_1_1": "TLS 1.1"}

_WEAK_CIPHERS = (
    ("high", re.compile(r"_NULL(_|$)(?!.*SCSV)|EXPORT|_anon_", re.I)),
    ("medium", re.compile(r"_RC4_|_3DES_|_DES_|_DES40_|_RC2_", re.I)),
)

# sslyze's ROBOT verdicts. Only the two VULNERABLE_* values are findings; the
# NOT_VULNERABLE_* values also contain the word "VULNERABLE", so never use a
# substring test here.
_ROBOT_SEVERITY = {
    "VULNERABLE_STRONG_ORACLE": "high",
    "VULNERABLE_WEAK_ORACLE": "medium",
}


def _cert_reason(pvr: list) -> str:
    """Best human-readable reason a certificate failed validation, across
    sslyze versions (validation_error in 5+, openssl_error_string earlier)."""
    for p in pvr:
        for key in ("validation_error", "openssl_error_string"):
            v = p.get(key)
            if v:
                return str(v)
    return ""


def _parse_ts(value) -> "datetime | None":
    from datetime import datetime, timezone

    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _days_left(leaf: dict) -> "int | None":
    from datetime import datetime, timezone

    end = _parse_ts(leaf.get("not_valid_after"))
    if end is None:
        return None
    return (end - datetime.now(timezone.utc)).days


def _dn(node) -> str:
    if isinstance(node, dict):
        return str(node.get("rfc4514_string") or "")
    return str(node or "")


def _classify_untrusted(leaf: dict, chain_len: int) -> tuple[str, str, str]:
    """(title, description, extra evidence) for a certificate that failed
    validation, worked out from the leaf itself rather than error strings,
    whose wording differs across sslyze/cryptography versions."""
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc)
    start, end = _parse_ts(leaf.get("not_valid_before")), _parse_ts(leaf.get("not_valid_after"))
    if end is not None and end < now:
        return ("Certificate has expired",
                "The server certificate's validity period has ended. Browsers show a full-page "
                "warning and many clients refuse to connect. Renew and redeploy it.",
                f"expired {end.date().isoformat()}")
    if start is not None and start > now:
        return ("Certificate is not yet valid",
                "The certificate's start date is in the future (often a wrong server clock or "
                "a premature deployment). Clients will reject it.",
                f"valid from {start.date().isoformat()}")
    subj, iss = _dn(leaf.get("subject")), _dn(leaf.get("issuer"))
    if subj and subj == iss:
        return ("Certificate is self-signed",
                "The server presents a self-signed certificate, so clients cannot verify who they "
                "are talking to. Users learn to click through warnings, which enables interception. "
                "Use a certificate from a trusted CA.",
                f"issuer = subject: {subj[:120]}")
    if chain_len == 1:
        return ("Certificate chain incomplete or untrusted",
                "The server sends only its own certificate and it does not chain to a trusted root. "
                "Install the intermediate certificate(s) or use a trusted CA.",
                "")
    return ("Certificate did not validate against trusted roots",
            "The server certificate is not trusted (untrusted CA, revoked, or a broken chain). "
            "Browsers will warn users.",
            "")


class SslyzeEngine(Engine):
    id = "sslyze"
    name = "sslyze"
    binary = "sslyze"
    category = "TLS / certificates"
    description = "Checks TLS protocols, cipher strength and certificate validity on HTTPS services."
    homepage = "https://github.com/nabla-c0d3/sslyze"
    stage = 2
    needs = ("httpx",)
    needs_web = True
    version_args = ("--help",)
    signature = re.compile(r"sslyze", re.I)

    def extract_version(self, output: str) -> str:
        m = re.search(r"(\d+\.\d+\.\d+)", output)
        return m.group(1) if m else "installed"

    def _https_endpoints(self, ctx: EngineContext) -> list[str]:
        eps: list[str] = []
        for url in ctx.base_urls():
            parts = urlsplit(url)
            if parts.scheme != "https":
                continue
            host = parts.hostname or ctx.host
            port = parts.port or 443
            ep = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            if ep not in eps:
                eps.append(ep)
        return eps

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        eps = self._https_endpoints(ctx)
        if not eps:
            raise EngineSkip("No HTTPS service found to check (sslyze needs an https endpoint).")
        return [str(exe), "--json_out", str(ctx.workdir / "sslyze.json"), *eps[:10]]

    def produced_valid_output(self, ctx: EngineContext) -> bool:
        # sslyze exits 1 when a server isn't compliant with its default
        # "intermediate" TLS policy, even on a perfectly healthy server with
        # nothing to flag. As long as it wrote a JSON report with scan
        # results, the run completed — don't let the exit code mark it failed.
        path = ctx.workdir / "sslyze.json"
        if not path.is_file():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return False
        return bool(data.get("server_scan_results"))

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        path = ctx.workdir / "sslyze.json"
        if not path.is_file():
            return result
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except json.JSONDecodeError:
            return result
        for server in data.get("server_scan_results", []):
            loc = server.get("server_location", {}) or {}
            host = str(loc.get("hostname") or loc.get("ip_address") or ctx.host)
            port = loc.get("port") or 443
            where = f"{host}:{port}"
            scan = server.get("scan_result") or server.get("scan_commands_results") or {}
            result.assets.append(AssetData(host, "domain", "sslyze", service=f"TLS :{port}"))
            self._check_protocols(scan, host, where, result)
            self._check_ciphers(scan, host, where, result)
            self._check_certificate(scan, host, where, result)
            self._check_vulns(scan, host, where, result)
        return result

    @staticmethod
    def _accepted(scan: dict, key: str) -> bool:
        node = (scan.get(f"{key}_cipher_suites") or {})
        res = node.get("result") or node
        suites = res.get("accepted_cipher_suites") if isinstance(res, dict) else None
        return bool(suites)

    def _check_protocols(self, scan, host, where, result):
        for key, (sev, why) in _WEAK_PROTOCOLS.items():
            try:
                if self._accepted(scan, key):
                    result.findings.append(FindingData(
                        title=f"Weak TLS protocol accepted: {_PROTOCOL_LABELS[key]}",
                        severity=sev, target=host, check_id=f"tls:{key}", category="tls",
                        description=why, evidence=where, matched_at=where,
                        severity_source="Elucetic TLS policy",
                    ))
            except (AttributeError, TypeError):
                continue

    def _check_ciphers(self, scan, host, where, result):
        """Weak ways to encrypt, in the protocol versions that are fine by themselves."""
        found: dict[str, list[str]] = {}
        for key, label in (("tls_1_0", "TLS 1.0"), ("tls_1_1", "TLS 1.1"), ("tls_1_2", "TLS 1.2"), ("tls_1_3", "TLS 1.3")):
            node = scan.get(f"{key}_cipher_suites") or {}
            res = (node.get("result") or node) if isinstance(node, dict) else {}
            for item in (res.get("accepted_cipher_suites") if isinstance(res, dict) else None) or []:
                suite = item.get("cipher_suite") if isinstance(item, dict) else None
                if not isinstance(suite, dict):
                    continue
                name = str(suite.get("name") or "")
                sev = next((s for s, pattern in _WEAK_CIPHERS if pattern.search(name)), None)
                if sev is None and suite.get("is_anonymous"):
                    sev = "high"
                if sev:
                    found.setdefault(sev, []).append(f"{label}: {name}")
        if not found:
            return
        names = [n for sev in ("high", "medium") for n in found.get(sev, [])]
        result.findings.append(FindingData(
            title="Weak cipher suites accepted", severity="high" if "high" in found else "medium", target=host,
            check_id="tls:weak-ciphers", category="tls", matched_at=where, evidence=where + "\n" + "\n".join(names[:40]),
            description=("The server agrees to connections with no real protection (no encryption, no proof of who it is, or "
                         "deliberately short keys). Turn these cipher suites off." if "high" in found else
                         "The server agrees to old encryption (RC4, DES or 3DES) with known weaknesses. Turn these cipher suites "
                         "off; every current browser supports better ones."),
            severity_source="Elucetic TLS policy"))

    def _check_certificate(self, scan, host, where, result):
        try:
            node = scan.get("certificate_info") or {}
            res = node.get("result") or node
            for dep in res.get("certificate_deployments", []):
                pvr = dep.get("path_validation_results") or []
                chain = dep.get("received_certificate_chain") or []
                leaf = chain[0] if chain and isinstance(chain[0], dict) else {}
                trusted = bool(pvr) and any(p.get("was_validation_successful") for p in pvr)
                if pvr and not trusted:
                    title, why, extra = _classify_untrusted(leaf, len(chain))
                    reason = _cert_reason(pvr)
                    evidence = where + (f" | {extra}" if extra else "") + (f" | sslyze: {reason[:300]}" if reason else "")
                    result.findings.append(FindingData(
                        title=title,
                        severity="medium", target=host, check_id="tls:cert-untrusted", category="tls",
                        description=why, evidence=evidence, matched_at=where,
                        severity_source="Elucetic TLS policy",
                    ))
                elif trusted:
                    days = _days_left(leaf)
                    if days is not None and 0 <= days <= 30:
                        result.findings.append(FindingData(
                            title=f"Certificate expires in {days} day{'s' if days != 1 else ''}",
                            severity="low", target=host, check_id="tls:cert-expiring", category="tls",
                            description="The certificate is valid but close to expiry. Renew it before "
                                        "browsers start rejecting it.",
                            evidence=f"{where} | not valid after {leaf.get('not_valid_after')}",
                            matched_at=where, severity_source="Elucetic TLS policy",
                        ))
                if dep.get("leaf_certificate_subject_matches_hostname") is False:
                    result.findings.append(FindingData(
                        title="Certificate hostname does not match",
                        severity="medium", target=host, check_id="tls:cert-hostname", category="tls",
                        description="The certificate is not valid for this hostname.",
                        evidence=where, matched_at=where, severity_source="Elucetic TLS policy",
                    ))
        except (AttributeError, TypeError):
            return

    def _check_vulns(self, scan, host, where, result):
        checks = [
            ("heartbleed", "is_vulnerable_to_heartbleed", "critical", "Vulnerable to Heartbleed (CVE-2014-0160); memory disclosure.", "CVE-2014-0160"),
            ("openssl_ccs_injection", "is_vulnerable_to_ccs_injection", "high", "Vulnerable to OpenSSL CCS injection (CVE-2014-0224).", "CVE-2014-0224"),
        ]
        for cmd, field, sev, why, cve in checks:
            try:
                node = scan.get(cmd) or {}
                res = node.get("result") or node
                if res.get(field):
                    result.findings.append(FindingData(
                        title=why.split(";")[0].split("(")[0].strip(),
                        severity=sev, target=host, check_id=f"tls:{cmd}", category="tls",
                        description=why, evidence=where, matched_at=where, cve=cve,
                        severity_source="sslyze",
                    ))
            except (AttributeError, TypeError):
                continue
        try:
            node = scan.get("robot") or {}
            res = node.get("result") or node
            rr = str(res.get("robot_result") or "").upper()
            # Accept both "VULNERABLE_WEAK_ORACLE" and "RobotScanResultEnum.VULNERABLE_WEAK_ORACLE".
            verdict = rr.rsplit(".", 1)[-1]
            sev = _ROBOT_SEVERITY.get(verdict)
            if sev:
                result.findings.append(FindingData(
                    title="Vulnerable to the ROBOT attack",
                    severity=sev, target=host, check_id="tls:robot", category="tls",
                    description="RSA decryption (ROBOT) weakness; can allow decryption of captured traffic.",
                    evidence=f"{where} ({rr})", matched_at=where, severity_source="sslyze",
                ))
        except (AttributeError, TypeError):
            return
