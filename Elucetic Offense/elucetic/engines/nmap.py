"""Nmap: port and service discovery."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .base import AssetData, Engine, EngineContext, EngineResult, FindingData

_PORTS_RE = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*$")
_DISCOVERED_RE = re.compile(r"^Discovered open port (\d+)/(\w+) on (\S+)", re.M)
_PROGRESS_RE = re.compile(r"^(?P<phase>.+?) Timing: About (?P<pct>[0-9.]+)% done", re.I)

# Services that are a concern merely by being reachable from the scanner's
# vantage point. Everything else open is reported as informational.
_EXPOSURE = {
    "docker": ("high", "Docker's remote control is exposed; without TLS anyone who reaches it controls the server"),
    "ajp13": ("medium", "AJP connector exposed; meant only for the web server in front of it (see Ghostcat, CVE-2020-1938)"),
    "java-rmi": ("medium", "Java remote interface exposed; often lets code run without a login"),
    "jdwp": ("high", "Java debugger exposed; it runs any code without a login"),
    "rsync": ("medium", "rsync exposed; shares are often readable without a password"),
    "nfs": ("medium", "Network file share (NFS) exposed; check which addresses may mount it"),
    "rpcbind": ("low", "RPC port mapper exposed; it lists internal services and can be abused for amplification"),
    "shell": ("medium", "Remote shell (rsh) exposed; it has no encryption"),
    "login": ("medium", "Remote login (rlogin) exposed; it has no encryption"),
    "exec": ("medium", "Remote execution (rexec) exposed; it has no encryption"),
    "x11": ("medium", "X11 display exposed; screens and keystrokes may be readable"),
    "ldap": ("low", "Directory service (LDAP) exposed; check for anonymous access"),
    "mqtt": ("low", "MQTT broker exposed; often deployed without a password"),
    "cassandra": ("medium", "Database service exposed to the network"),
    "couchdb": ("medium", "Database service exposed to the network"),
    "wsman": ("low", "Windows remote management (WinRM) exposed"),
    "telnet": ("medium", "Cleartext remote administration protocol exposed"),
    "ftp": ("low", "FTP exposed; credentials and data travel in cleartext unless FTPS is enforced"),
    "ms-wbt-server": ("medium", "RDP exposed to the network"),
    "microsoft-ds": ("medium", "SMB exposed to the network"),
    "netbios-ssn": ("medium", "NetBIOS session service exposed"),
    "mysql": ("medium", "Database service exposed to the network"),
    "postgresql": ("medium", "Database service exposed to the network"),
    "ms-sql-s": ("medium", "Database service exposed to the network"),
    "oracle-tns": ("medium", "Database service exposed to the network"),
    "mongodb": ("medium", "Database service exposed to the network"),
    "redis": ("medium", "Redis exposed; often deployed without authentication"),
    "memcache": ("medium", "Memcached exposed; can be abused for data leakage and amplification"),
    "elasticsearch": ("medium", "Elasticsearch exposed; often deployed without authentication"),
    "vnc": ("medium", "VNC remote desktop exposed"),
    "snmp": ("low", "SNMP exposed; check for default community strings"),
}


class NmapEngine(Engine):
    id = "nmap"
    name = "Nmap"
    binary = "nmap"
    category = "Network discovery"
    description = "Finds open ports and identifies the services and versions behind them."
    homepage = "https://nmap.org/download.html"
    stage = 1
    version_args = ("--version",)
    signature = re.compile(r"Nmap version", re.I)

    def extract_version(self, output: str) -> str:
        m = re.search(r"Nmap version ([0-9.]+\w*)", output)
        return m.group(1) if m else "unknown"

    def validate_options(self, options: dict) -> dict:
        out: dict = {}
        ports = str(options.get("ports") or "").replace(" ", "")
        if ports:
            if not _PORTS_RE.match(ports):
                raise ValueError("Nmap ports must look like 22,80,443 or 1-1024.")
            out["ports"] = ports
        else:
            try:
                top = int(options.get("top_ports") or 1000)
            except (TypeError, ValueError):
                top = 1000
            out["top_ports"] = max(10, min(65535, top))
        out["service_detection"] = bool(options.get("service_detection", True))
        timing = str(options.get("timing") or "T4").upper()
        out["timing"] = timing if timing in ("T2", "T3", "T4") else "T4"
        return out

    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]:
        o = self.validate_options(ctx.options)
        # No --open: it hides the host block entirely when nothing is open,
        # which makes "every port filtered" indistinguishable from "no data".
        # -v: open ports are also printed as they are found (see _from_console).
        cmd = [str(exe), "-v", "-Pn", f"-{o['timing']}", "--stats-every", "3s"]
        if o["service_detection"]:
            cmd.append("-sV")
        if "ports" in o:
            cmd += ["-p", o["ports"]]
        else:
            cmd += ["--top-ports", str(o["top_ports"])]
        if ":" in ctx.host:
            cmd.append("-6")
        cmd += ["-oX", str(ctx.workdir / "nmap.xml"), ctx.host]
        return cmd

    def parse_progress(self, line: str):
        m = _PROGRESS_RE.search(line)
        if not m:
            return None
        pct = float(m.group("pct"))
        phase = m.group("phase").strip()
        # Port scanning dominates; service detection is the long tail.
        if "service" in phase.lower():
            overall = 60 + pct * 0.4
        elif "script" in phase.lower():
            overall = 90 + pct * 0.1
        else:
            overall = pct * 0.6
        return int(overall), f"{phase} · {pct:.0f}%"

    @staticmethod
    def _no_response_finding(ctx: EngineContext, scanned: int, states: dict) -> FindingData:
        """An explicit record that nothing was open, so an empty result can't
        be mistaken for a clean bill of health on an unreachable host."""
        total = sum(states.values()) or scanned
        filtered = sum(n for s, n in states.items() if "filtered" in s)
        breakdown = ", ".join(f"{n} {s}" for s, n in sorted(states.items())) or "no responses recorded"
        if not states or (total and filtered >= total):
            title = "No ports responded: host unreachable or fully firewalled"
            why = (f"None of the {total or 'scanned'} ports answered. The target may be offline, or a firewall "
                   "between this PC and the target (yours, your ISP's, or the target's) is dropping the traffic. "
                   "Check that the target loads from this machine before trusting other tools' empty results.")
        else:
            title = "No open ports found"
            why = f"All {total} scanned ports were closed or filtered."
        return FindingData(
            title=title, severity="info", target=ctx.host, check_id="ports:none",
            category="reachability", description=why, evidence=f"Ports scanned: {total}\n{breakdown}",
            matched_at=ctx.host, severity_source="Informational",
        )

    @staticmethod
    def _from_console(ctx: EngineContext) -> EngineResult:
        """Nmap writes its report at the very end, so a scan that was stopped or ran
        out of time has none. The open ports it had printed by then still count."""
        result = EngineResult()
        try:
            text = (ctx.workdir / "console.log").read_text(encoding="utf-8", errors="replace")
        except OSError:
            return result
        for port, proto, addr in dict.fromkeys(_DISCOVERED_RE.findall(text)):
            result.assets.append(AssetData(addr, "ip", "nmap", service=f"{port}/{proto}"))
            result.findings.append(FindingData(
                title=f"Open port {port}/{proto}", severity="info", target=ctx.host, check_id=f"port:{proto}/{port}",
                category="service", matched_at=f"{ctx.host}:{port}", evidence=f"{addr}:{port}/{proto}",
                description="Open port discovered by Nmap. The scan ended before Nmap worked out which service this is, "
                            "and other ports may not have been tested.",
                severity_source="Informational"))
        return result

    def parse_results(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        path = ctx.workdir / "nmap.xml"
        if not path.is_file():
            return self._from_console(ctx)
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError):
            return self._from_console(ctx)
        scanned = sum(int(si.get("numservices") or 0) for si in root.findall("scaninfo"))
        hosts = root.findall("host")
        if not hosts:
            result.findings.append(self._no_response_finding(ctx, scanned, {}))
        for host in hosts:
            open_ports = [
                p for p in host.findall("ports/port")
                if (p.find("state") is not None and p.find("state").get("state") == "open")
            ]
            if not open_ports:
                states: dict[str, int] = {}
                for ep in host.findall("ports/extraports"):
                    states[ep.get("state", "?")] = states.get(ep.get("state", "?"), 0) + int(ep.get("count") or 0)
                for p in host.findall("ports/port"):
                    st = p.find("state")
                    if st is not None:
                        states[st.get("state", "?")] = states.get(st.get("state", "?"), 0) + 1
                result.findings.append(self._no_response_finding(ctx, scanned, states))
            # Element truthiness depends on child count, so test for None explicitly.
            addr_el = host.find("address[@addrtype='ipv4']")
            if addr_el is None:
                addr_el = host.find("address[@addrtype='ipv6']")
            addr = addr_el.get("addr") if addr_el is not None else ctx.host
            names = [h.get("name") for h in host.findall("hostnames/hostname") if h.get("name")]
            label = names[0] if names else addr
            result.assets.append(AssetData(addr, "ip", "nmap"))
            for n in names:
                result.assets.append(AssetData(n, "domain", "nmap"))
            for port in host.findall("ports/port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                proto = port.get("protocol", "tcp")
                portid = port.get("portid", "?")
                svc = port.find("service")
                svc_name = (svc.get("name") if svc is not None else "") or "unknown"
                if svc is not None and svc.get("tunnel") == "ssl" and not svc_name.endswith("s"):
                    svc_name = f"ssl/{svc_name}"
                product = " ".join(
                    x for x in (
                        svc.get("product") if svc is not None else "",
                        svc.get("version") if svc is not None else "",
                        svc.get("extrainfo") if svc is not None else "",
                    ) if x
                )
                title = f"Open port {portid}/{proto}: {svc_name}" + (f" ({product})" if product else "")
                base_name = svc_name.split("/")[-1]
                severity, why = _EXPOSURE.get(base_name, ("info", ""))
                result.findings.append(
                    FindingData(
                        title=title,
                        severity=severity,
                        target=label,
                        check_id=f"port:{proto}/{portid}",
                        category="exposure" if severity != "info" else "service",
                        description=why or "Open port discovered by Nmap.",
                        evidence=f"{addr}:{portid}/{proto} {svc_name} {product}".strip(),
                        matched_at=f"{label}:{portid}",
                        severity_source="Elucetic exposure heuristic" if why else "Informational",
                    )
                )
                result.assets.append(AssetData(addr, "ip", "nmap", service=f"{portid}/{proto} {svc_name} {product}".strip()))
        return result
