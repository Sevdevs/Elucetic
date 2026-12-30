"""The tool runner and the scan scheduler: Stop always works, text arrives whole,
and a slow tool only holds up the tools that need it."""
import sys
import time

import pytest

from elucetic import orchestrator as o
from elucetic.engines import ENGINE_CLASSES
from elucetic.engines.base import LineReader, run_process


def _run(tmp_path, cmd, **kw):
    lines = []
    args = {"on_line": lines.append, "should_cancel": lambda: False, "timeout_seconds": 30, **kw}
    return run_process(cmd, cwd=tmp_path, log_path=tmp_path / "log", **args), lines


def test_stop_works_while_a_tool_never_stops_printing(tmp_path):
    t = time.monotonic()
    out, _ = _run(tmp_path, [sys.executable, "-c", "while 1: print('busy ' * 5)"], cancel_poll=0.1,
                  on_line=lambda line: time.sleep(0.0001), should_cancel=lambda: time.monotonic() - t > 0.5)
    assert out.reason == "cancelled" and time.monotonic() - t < 5


def test_the_time_limit_ends_the_tool_and_its_helpers(tmp_path):
    import psutil

    code = "import subprocess,sys,time; print(subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']).pid, flush=True); time.sleep(60)"
    out, lines = _run(tmp_path, [sys.executable, "-c", code], timeout_seconds=1)
    assert out.reason == "timed_out"
    time.sleep(0.2)
    pid = int(lines[0])
    assert not psutil.pid_exists(pid) or psutil.Process(pid).status() == "zombie"


def test_all_output_and_the_exit_code_are_kept(tmp_path):
    out, lines = _run(tmp_path, [sys.executable, "-c", "import sys; [print(i) for i in range(3000)]; print('last', end=''); sys.exit(3)"])
    assert out.return_code == 3 and out.reason == "completed" and lines[-1] == "last" and out.tail[-1] == "last"
    assert (tmp_path / "log").read_text().split() == [str(i) for i in range(3000)] + ["last"]


@pytest.mark.parametrize("size", [1, 2, 3, 7, 1000])
def test_text_cut_anywhere_arrives_whole(size):
    raw = "\x1b[1;31mcafé\x1b[0m → 10%\r20%\r\n\x1b[2Kдом\nend".encode()
    r, text, lines = LineReader(), "", []
    for i in range(0, len(raw) + 1, size):
        chunk = raw[i:i + size]
        t, done = r.feed(chunk, final=not chunk)
        text, lines = text + t, lines + done
    lines += r.feed(b"", final=True)[1]
    assert lines == ["café → 10%", "20%", "дом", "end"] and "\x1b" not in text


def test_a_line_that_never_ends_does_not_fill_the_memory():
    r, n = LineReader(), 0
    for _ in range(80):
        n += sum(map(len, r.feed(b"x" * 65536)[1]))
    assert n > 3 << 20 and r._size <= r.MAX_LINE + 65536


def _plan(monkeypatch, tmp_path, engines, seconds, outputs=None, options=None):
    began, ended = {}, {}

    def fake(scan_id, run_id, engine, target, opts, workdir, upstream):
        began[engine] = (time.monotonic(), upstream)
        time.sleep(seconds.get(engine, 0.02))
        ended[engine] = time.monotonic()
        if engine == "boom":
            raise RuntimeError
        return (outputs or {}).get(engine, {})

    monkeypatch.setattr(o, "_run_engine", fake)
    monkeypatch.setattr(o, "_login_before", lambda opts, up: began.setdefault(o._LOGIN, (time.monotonic(), up)) and {"seen": 1})
    login = o._run_plan("s", [(i, e, ENGINE_CLASSES[e].stage) for i, e in enumerate(engines)], "t", options or {}, tmp_path)
    return began, ended, login


def test_a_slow_port_scan_does_not_hold_up_the_web_tools(monkeypatch, tmp_path):
    began, ended, _ = _plan(monkeypatch, tmp_path, list(ENGINE_CLASSES), {"nmap": 1.0},
                            {"httpx": {"live_urls": ["http://t"]}, "katana": {"crawled_urls": ["http://t/a"]}, "subfinder": {"subdomains": ["a.t"]}})
    assert set(began) == set(ENGINE_CLASSES)
    assert all(ended[e] < ended["nmap"] for e in ENGINE_CLASSES if e != "nmap")
    for e in ("nuclei", "ffuf", "zap"):  # and still get everything they need
        assert began[e][1]["live_urls"] and began[e][1]["crawled_urls"]
    assert began["dnsx"][1]["subdomains"] == ["a.t"]


def test_tools_left_out_of_a_scan_are_not_waited_for(monkeypatch, tmp_path):
    began, _, _ = _plan(monkeypatch, tmp_path, ["zap", "dnsx", "nuclei"], {})
    assert set(began) == {"zap", "dnsx", "nuclei"}


def test_the_login_is_checked_after_httpx_and_before_every_web_tool(monkeypatch, tmp_path):
    began, ended, login = _plan(monkeypatch, tmp_path, ["nmap", "httpx", "katana", "nuclei"], {},
                                {"httpx": {"live_urls": ["http://t"]}}, {"auth": {"cookie": "a=b"}})
    assert login == {"seen": 1} and began[o._LOGIN][1] == {"live_urls": ["http://t"]}
    assert ended["httpx"] <= began[o._LOGIN][0] <= min(began["katana"][0], began["nuclei"][0])


def test_what_a_tool_needs_comes_before_it():
    for cls in ENGINE_CLASSES.values():
        assert all(ENGINE_CLASSES[n].stage < cls.stage for n in cls.needs)


# ---- results ------------------------------------------------------------------

def _ctx(tmp_path):
    from elucetic.engines.base import EngineContext

    return EngineContext(target="t.example", host="t.example", is_ip=False, options={}, workdir=tmp_path, wordlist=tmp_path / "w", upstream={}, auth_headers=[])


def test_a_tool_may_save_its_results_at_the_time_limit(tmp_path):
    code = "import time\ntry: time.sleep(60)\nexcept KeyboardInterrupt: open('found.json','w').write('kept')"
    out, _ = _run(tmp_path, [sys.executable, "-c", code], timeout_seconds=1)
    assert out.reason == "timed_out" and (tmp_path / "found.json").read_text() == "kept"


def test_open_ports_survive_an_unfinished_port_scan(tmp_path):
    from elucetic.engines.nmap import NmapEngine

    (tmp_path / "nmap.xml").write_text("<?xml version='1.0'?><nmaprun><scaninfo numservices='1000'/>")
    (tmp_path / "console.log").write_text("Discovered open port 22/tcp on 10.0.0.5\nDiscovered open port 443/tcp on 10.0.0.5\nDiscovered open port 22/tcp on 10.0.0.5\n")
    r = NmapEngine().parse_results(_ctx(tmp_path))
    assert [f.check_id for f in r.findings] == ["port:tcp/22", "port:tcp/443"]
    (tmp_path / "console.log").write_text("Starting Nmap\n")
    assert NmapEngine().parse_results(_ctx(tmp_path)).findings == [], "nothing known is not the same as nothing open"


@pytest.mark.parametrize("names,severity", [
    (["TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"], None),
    (["TLS_RSA_WITH_3DES_EDE_CBC_SHA"], "medium"), (["TLS_ECDHE_RSA_WITH_RC4_128_SHA"], "medium"),
    (["TLS_RSA_WITH_NULL_SHA256", "TLS_RSA_WITH_RC4_128_SHA"], "high"), (["TLS_DH_anon_WITH_AES_128_CBC_SHA"], "high"),
    (["TLS_RSA_EXPORT_WITH_RC4_40_MD5"], "high")])
def test_weak_ciphers_are_reported(tmp_path, names, severity):
    import json

    from elucetic.engines.sslyze import SslyzeEngine

    scan = {"tls_1_2_cipher_suites": {"status": "COMPLETED", "result": {"accepted_cipher_suites": [{"cipher_suite": {"name": n}} for n in names]}}}
    (tmp_path / "sslyze.json").write_text(json.dumps({"server_scan_results": [{"server_location": {"hostname": "t.example", "port": 443}, "scan_result": scan}]}))
    found = [f for f in SslyzeEngine().parse_results(_ctx(tmp_path)).findings if f.check_id == "tls:weak-ciphers"]
    assert [f.severity for f in found] == ([severity] if severity else [])


def test_a_huge_crawl_is_read_quickly(tmp_path):
    import json

    from elucetic.engines.projectdiscovery import KatanaEngine

    with open(tmp_path / "katana.jsonl", "w") as f:
        for i in range(60_000):
            f.write(json.dumps({"request": {"endpoint": f"http://t.example/{i % 40_000}"}}) + "\n")
        f.write('{"request": {"endp')
    t = time.monotonic()
    assert len(KatanaEngine().parse_results(_ctx(tmp_path)).outputs["crawled_urls"]) == 40_000 and time.monotonic() - t < 8
