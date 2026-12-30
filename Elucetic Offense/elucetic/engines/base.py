"""Common engine-adapter interface and the process runner every adapter uses.

Each adapter only knows how to (1) find and identify its binary, (2) build a
command line, (3) read progress out of its console output, and (4) parse its
native output file into Elucetic's unified finding/asset shapes. Running,
streaming, cancelling and time-limiting the process is shared code here, so
every tool behaves the same way under the orchestrator."""

from __future__ import annotations

import codecs
import os
import re
import shutil
import signal
import subprocess
import threading
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

try:
    import psutil
except ImportError:  # pragma: no cover - psutil is in requirements
    psutil = None

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_SPLIT_RE = re.compile(r"[\r\n]+")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def cvss_bucket(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


@dataclass
class FindingData:
    title: str
    severity: str
    target: str
    check_id: str  # stable identifier of the check (template id, port, path...)
    category: str = ""
    description: str = ""
    evidence: str = ""
    matched_at: str = ""
    cvss: float | None = None
    cve: str = ""
    references: list[str] = field(default_factory=list)
    severity_source: str = ""


@dataclass
class AssetData:
    value: str
    kind: str  # domain | ip | url
    source: str
    service: str | None = None


@dataclass
class EngineResult:
    findings: list[FindingData] = field(default_factory=list)
    assets: list[AssetData] = field(default_factory=list)
    # Data handed to later-stage engines, e.g. {"live_urls": [...]}
    outputs: dict = field(default_factory=dict)


# Addresses that end a login. A scan given a login must not visit them: every
# tool after that would test the login page instead. Also read by katana (Go).
LOGOUT = r"(?i)(log|sign)[-_]?(out|off)"


@dataclass
class EngineContext:
    target: str  # as entered by the user (normalised host for most tools)
    host: str
    is_ip: bool
    options: dict
    workdir: Path
    wordlist: Path
    upstream: dict = field(default_factory=dict)
    # Validated HTTP auth headers ("Name: value") for authenticated web-app
    # testing. Empty for an unauthenticated scan. Set once by the orchestrator
    # and sent by every web engine; recon/TLS/port engines ignore it.
    auth_headers: list[str] = field(default_factory=list)

    def header_args(self, flag: str = "-H") -> list[str]:
        """Auth headers as repeated CLI args, e.g. ['-H', 'Cookie: ...'].
        gowitness uses a different flag name, so it is a parameter."""
        args: list[str] = []
        for h in self.auth_headers:
            args += [flag, h]
        return args

    def base_urls(self) -> list[str]:
        """Live web roots: from httpx when it ran, otherwise a best guess."""
        live = self.upstream.get("live_urls") or []
        roots = [u for u in live if _same_host(u, self.host)]
        if roots:
            return roots
        if "://" in self.target:
            return [self.target.rstrip("/")]
        # httpx didn't run, so we don't know which scheme is live: try both.
        host = f"[{self.host}]" if ":" in self.host else self.host  # IPv6
        return [f"https://{host}", f"http://{host}"]

    def web_targets(self, limit: int = 2000, by_path: bool = False) -> list[str]:
        """Every in-scope URL worth testing: the live roots plus whatever
        katana crawled. Deduped, order-stable, same-host only, capped.

        With by_path=True, URLs that differ only in their query string or
        fragment collapse to one (the first seen). A crawl of a real app
        yields hundreds of query-string variants of the same few endpoints;
        testing each one multiplies a scanner's request volume with almost no
        extra coverage, so per-path testing keeps the load proportionate.
        A file stands for its folder: a scanner adds its own paths to what it is
        given, and ``/login.php/admin.php`` just shows the login page again, which
        made a check for another product report a critical flaw that wasn't there."""
        seen: dict[str, None] = {}   # the URLs we return, order-stable
        keys: set[str] = set()       # dedupe keys (path-only when by_path)

        def key_for(u: str) -> str:
            if not by_path:
                return u
            p = urlsplit(u)
            return f"{p.scheme}://{(p.hostname or '').lower()}:{p.port or ''}{p.path.rstrip('/')}"

        for u in self.base_urls():
            k = key_for(u)
            if k not in keys:
                keys.add(k)
                seen.setdefault(u, None)
        for u in self.upstream.get("crawled_urls") or []:
            if not _same_host(u, self.host):
                continue
            if by_path:
                u = _folder(u)
            k = key_for(u)
            if k in keys:
                continue
            keys.add(k)
            seen.setdefault(u, None)
            if len(seen) >= limit:
                break
        return list(seen)


def _folder(url: str) -> str:
    """The folder a file is in; an address that doesn't look like a file as it is."""
    p = urlsplit(url)
    name = p.path.rsplit("/", 1)[-1]
    return f"{p.scheme}://{p.netloc}{p.path[:-len(name)]}" if "." in name else url


def _same_host(url: str, host: str) -> bool:
    return (urlsplit(url).hostname or "").lower() == host.lower()


class EngineSkip(Exception):
    """Raised from build_command when there is genuinely nothing for this
    engine to do (e.g. dnsx with no subdomains to resolve). The run is
    marked 'skipped' with this reason, not 'failed'."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Engine(ABC):
    id: str
    name: str
    binary: str
    category: str
    description: str
    homepage: str
    stage: int = 1  # how the tools are grouped on screen
    # The tools whose results this one works with. It starts as soon as those of
    # them that are part of the scan have finished, not when a whole stage has.
    needs: tuple[str, ...] = ()
    domain_only: bool = False  # e.g. subfinder can't enumerate an IP
    needs_web: bool = False  # only useful against a live web service
    version_args: tuple[str, ...] = ("-version",)
    version_timeout: float = 15.0
    # Regex the version output must match, so an unrelated program that
    # happens to share the binary name (Python's own `httpx` CLI, say) is
    # never mistaken for the real tool.
    signature: re.Pattern = re.compile(r".")

    _cache: dict = {}

    # ---- discovery --------------------------------------------------------
    def candidate_paths(self, tools_dir: Path) -> list[Path]:
        names = [self.binary + (".exe" if os.name == "nt" else "")]
        if os.name == "nt":
            names.append(self.binary)
        found: list[Path] = []
        for n in names:
            p = tools_dir / n
            if p.is_file():
                found.append(p)
        on_path = shutil.which(self.binary)
        if on_path:
            found.append(Path(on_path))
        if self.id == "nmap" and os.name == "nt":
            for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
                if base:
                    p = Path(base) / "Nmap" / "nmap.exe"
                    if p.is_file():
                        found.append(p)
        return found

    def locate(self, tools_dir: Path) -> tuple[Path | None, str | None]:
        """Return (path, version) for the first candidate whose version output
        matches this tool's signature."""
        for path in self.candidate_paths(tools_dir):
            version = self._probe_version(path)
            if version is not None:
                return path, version
        return None, None

    def _probe_version(self, path: Path) -> str | None:
        try:
            key = (str(path), path.stat().st_mtime)
        except OSError:
            return None
        if key in Engine._cache:
            return Engine._cache[key]
        version = None
        try:
            r = subprocess.run(
                [str(path), *self.version_args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.version_timeout,
                **_popen_flags(),
            )
            out = strip_ansi((r.stdout or "") + "\n" + (r.stderr or ""))
            if self.signature.search(out):
                version = self.extract_version(out)
        except (OSError, subprocess.SubprocessError):
            # Too slow just now (a PC busy starting up), or not runnable. Not
            # remembered, or the tool would count as missing until a restart.
            return None
        Engine._cache[key] = version
        return version

    def extract_version(self, output: str) -> str:
        m = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", output)
        return m.group(1) if m else "unknown"

    # ---- execution --------------------------------------------------------
    def validate_options(self, options: dict) -> dict:
        return {}

    @abstractmethod
    def build_command(self, ctx: EngineContext, exe: Path) -> list[str]: ...

    def parse_progress(self, line: str) -> tuple[int | None, str] | None:
        return None

    @abstractmethod
    def parse_results(self, ctx: EngineContext) -> EngineResult: ...

    def produced_valid_output(self, ctx: EngineContext) -> bool:
        """Did the tool write a complete, parseable output artifact?

        The orchestrator fails a run when the process exits non-zero and no
        findings were stored. Some tools exit non-zero for reasons that are
        not failures — sslyze returns 1 when a server is merely not compliant
        with its default TLS policy, even though the scan completed and the
        JSON report is intact (a clean server then legitimately yields zero
        findings). An engine overrides this to confirm, from its own output
        file, that the run actually completed, so a benign non-zero exit is
        not reported to the operator as a failure. Default: no opinion."""
        return False


# ---- process runner -------------------------------------------------------

def _popen_flags() -> dict:
    if os.name == "nt":
        return {
            "creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        }
    return {"start_new_session": True}


def kill_tree(proc: subprocess.Popen) -> None:
    """End a tool and everything it started. Children whose own parent already
    exited (a browser or Java helper) are found through the process group."""
    children = []
    if psutil is not None:
        try:
            children = psutil.Process(proc.pid).children(recursive=True)
        except psutil.Error:
            pass
    if os.name != "nt" and proc.returncode is None:  # started with start_new_session: its group is its own
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for c in children:
        try:
            c.kill()
        except psutil.Error:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


FINISH_SECONDS = 8.0


def _ask_to_finish(proc: subprocess.Popen) -> None:
    """At the time limit, do what Ctrl+C does and give the tool a moment: ffuf,
    for one, only writes what it found when it ends by itself."""
    if os.name == "nt" or proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGINT)
        proc.wait(timeout=FINISH_SECONDS)
    except (ProcessLookupError, PermissionError, subprocess.TimeoutExpired):
        pass


@dataclass
class ProcessOutcome:
    return_code: int | None
    reason: str  # completed | cancelled | timed_out
    tail: list[str]


class LineReader:
    """Turns raw console bytes into clean lines. Characters and colour codes that
    are cut in two by the pipe are held back until the rest arrives, and a line
    that never ends is given out in pieces instead of filling the memory."""

    MAX_LINE = 1 << 20
    _OPEN_ESCAPE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*)?$")

    def __init__(self):
        self._decode = codecs.getincrementaldecoder("utf-8")(errors="replace").decode
        self._escape, self._parts, self._size = "", [], 0

    def feed(self, chunk: bytes, final: bool = False) -> tuple[str, list[str]]:
        """The clean text of this chunk (for the log) and the lines it completed."""
        text = self._escape + self._decode(chunk, final)
        self._escape = ""
        if not final and (m := self._OPEN_ESCAPE.search(text)) and len(m.group()) < 64:
            text, self._escape = text[:m.start()], m.group()
        text = strip_ansi(text)
        pieces = _SPLIT_RE.split(text)
        lines = []
        for n, piece in enumerate(pieces):
            if n:  # a line end came before this piece
                lines.append("".join(self._parts))
                self._parts, self._size = [], 0
            if piece:
                self._parts.append(piece)
                self._size += len(piece)
        if self._parts and (final or self._size > self.MAX_LINE):
            lines.append("".join(self._parts))
            self._parts, self._size = [], 0
        return text, [x for line in lines if (x := line.strip())]


def run_process(
    cmd: list[str],
    *,
    cwd: Path,
    log_path: Path,
    on_line: Callable[[str], None],
    should_cancel: Callable[[], bool],
    timeout_seconds: float,
    cancel_poll: float = 0.5,
    on_start: Callable[[int], None] | None = None,
) -> ProcessOutcome:
    """Run a tool, giving every console line to ``on_line`` while enforcing Stop
    and a hard deadline. The supervisor sleeps until a line arrives, the tool
    ends or the next check is due, and it makes those checks however much the
    tool prints. When it prints faster than ``on_line`` can keep up, older
    progress lines are dropped; the log on disk always has all of them."""
    proc = subprocess.Popen(cmd, cwd=str(cwd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, bufsize=0, **_popen_flags())
    if on_start is not None:
        try:
            on_start(proc.pid)
        except Exception:
            pass
    waiting: deque = deque(maxlen=5000)
    recent: deque = deque(maxlen=60)  # kept here, so the last lines are never among the dropped ones
    news, ended = threading.Event(), threading.Event()

    def reader():
        lines = LineReader()
        try:
            with open(log_path, "a", encoding="utf-8", errors="replace") as log:
                while True:
                    chunk = proc.stdout.read(65536)
                    text, done = lines.feed(chunk, final=not chunk)
                    if text:
                        try:
                            log.write(text)
                            log.flush()
                        except OSError:
                            pass  # a full disk must not block the tool
                    if done:
                        recent.extend(done)
                        waiting.extend(done)
                        news.set()
                    if not chunk:
                        break
        except (OSError, ValueError):
            pass
        finally:
            ended.set()
            news.set()

    threading.Thread(target=reader, name=f"elucetic-reader-{proc.pid}", daemon=True).start()

    def hand_out(until: float | None) -> None:
        while waiting and (until is None or time.monotonic() < until):
            try:
                on_line(waiting.popleft())
            except IndexError:
                return
            except Exception:
                pass  # a parsing bug in one adapter must never wedge the scan

    deadline = time.monotonic() + max(1.0, timeout_seconds)
    next_check, exited_at, reason = 0.0, None, "completed"
    while True:
        now = time.monotonic()
        if proc.poll() is not None:
            exited_at = exited_at or now
            # A grandchild may still hold the pipe open: don't wait for it long.
            if ended.is_set() or now - exited_at >= 2.0:
                break
        if now >= deadline:
            reason = "timed_out"
            break
        if exited_at is None and now >= next_check:
            next_check = now + cancel_poll
            try:
                if should_cancel():
                    reason = "cancelled"
                    break
            except Exception:
                pass
        wake = min(deadline, next_check if exited_at is None else exited_at + 2.0)
        if ended.is_set():  # it closed its output and is about to exit
            try:
                proc.wait(timeout=max(0.0, min(0.25, wake - time.monotonic())))
            except subprocess.TimeoutExpired:
                pass
            continue
        if not waiting:
            news.wait(max(0.0, wake - time.monotonic()))
        news.clear()
        hand_out(min(wake, time.monotonic() + 0.25))

    if reason == "timed_out":
        _ask_to_finish(proc)
    if reason != "completed":
        kill_tree(proc)
    ended.wait(timeout=2.0)
    hand_out(time.monotonic() + 5.0)
    try:
        rc = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        kill_tree(proc)
        rc = proc.poll()
    return ProcessOutcome(rc, reason, list(recent))
