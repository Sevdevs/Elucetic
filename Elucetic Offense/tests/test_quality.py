"""Merging findings into problems, how sure each is, and what a scan didn't check."""
import datetime as dt
import importlib.util
import json
import threading
from pathlib import Path

import pytest
from sqlalchemy import select

from elucetic import logincheck, quality, reporting
from elucetic.db import session_scope
from elucetic.models import EngineRun, Finding, Scan

HERE = Path(__file__).parent
TODAY = dt.date(2026, 12, 25)


def lab(name):
    """The findings of a real full scan of the practice lab, evidence shortened."""
    return json.loads((HERE / "data" / f"lab-{name}.json").read_text())


def finding(title, severity="medium", engine="nuclei", at="http://a.test/x", **more):
    return {"id": more.pop("id", abs(hash((title, at, engine))) % 10**6), "title": title, "severity": severity,
            "engine": engine, "matched_at": at, "target": "a.test", "review_status": "open", **more}


def scorer():
    spec = importlib.util.spec_from_file_location("score", HERE.parent / "lab" / "score.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("name,found,to_read", [("dvwa", 6, 6), ("heartbleed", 6, 6), ("login", 6, 6)])
def test_lab_score_does_not_get_worse(name, found, to_read):
    raw, new = scorer().score(name, lab(name))
    assert len(new["found"]) >= found and set(raw["found"]) <= set(new["found"])
    assert new["repeats"] == 0 and new["false"] == [] and new["silent"] == []
    assert new["to_read"] <= to_read


@pytest.mark.parametrize("name", ["dvwa", "heartbleed", "login"])
def test_every_finding_ends_up_in_exactly_one_place(name):
    findings = lab(name)["findings"]
    r = quality.problems(findings, today=TODAY)
    # Merging also makes entries of its own, which reuse a scan finding's id under a
    # new title. Leave those out, but count every finding the scan itself stored,
    # the login check included.
    stored = {(f["id"], f["title"]) for f in findings}
    own = [f["id"] for p in r["problems"] + r["notes"] for f in p["findings"]
           if f["severity_source"] != "Elucetic" or (f["id"], f["title"]) in stored]
    assert sorted(own) == sorted(f["id"] for f in findings)


def test_a_serious_finding_is_never_filed_as_an_observation():
    for title in ("Firewall login bypass", "PHP Detect", "Exposed README.md", "WAF Detection (x)", "robots.txt file"):
        for severity in ("critical", "high", "medium", "low"):
            r = quality.problems([finding(title, severity)])
            assert len(r["problems"]) == 1 and not r["notes"], (title, severity)
    r = quality.problems([finding("Technology detected", "info", cve="CVE-2024-12345")])
    assert len(r["problems"]) == 1


def test_different_flaws_stay_apart():
    r = quality.problems([
        finding("Grafana Default Login", "high", at="http://a.test:3000/login"),
        finding("Tomcat Default Login", "high", at="http://a.test:8080/manager"),
        finding("Missing Security Headers bypass", "high", cve="CVE-2024-11111"),
        finding("Missing Security Headers bypass", "high", cve="CVE-2024-22222"),
        finding("Certificate is self-signed", engine="sslyze", at="a.test:443"),
        finding("Certificate is self-signed", engine="sslyze", at="a.test:8443")])
    assert len(r["problems"]) == 6
    assert {"Grafana Default Login", "Tomcat Default Login"} <= {p["title"] for p in r["problems"]}


def test_two_tools_on_one_flaw_become_one_problem():
    r = quality.problems([finding("Old library", "high", cve="CVE-2024-11111", id=1),
                          finding("Old library, again", "critical", engine="nmap", evidence="a.test:80/tcp http",
                                  cve="CVE-2024-11111", id=2)])
    (p,) = r["problems"]
    assert p["severity"] == "critical" and sorted(p["finding_ids"]) == [1, 2]
    assert p["why"] == "2 tools found it independently"


def test_a_match_below_another_page_is_only_possible():
    r = quality.problems([finding("Other Product - File Write", "critical", at="http://a.test/login.php/abc.php")])
    assert r["problems"][0]["confidence"] == "possible"


def test_a_page_stands_for_its_folder(tmp_path):
    from elucetic.engines.base import EngineContext

    pages = ["", "login.php", "app/css/login.css", "app/", "app/x.php?a=1", "app/x.php?a=2", "blog", "blog/"]
    c = EngineContext(target="a.test", host="a.test", is_ip=False, options={}, workdir=tmp_path, wordlist=tmp_path,
                      upstream={"live_urls": ["http://a.test"], "crawled_urls": [f"http://a.test/{p}" for p in pages]})
    assert c.web_targets(by_path=True) == ["http://a.test", "http://a.test/app/css/", "http://a.test/app/", "http://a.test/blog"]


def test_every_problem_says_how_to_fix_it():
    r = quality.problems([finding("Some unknown thing", "high"), finding("Other", "low", cve="CVE-2024-11111"),
                          finding("/.git/HEAD [301]", "low", "ffuf", "http://a.test/.git/HEAD")])
    assert len(r["problems"]) == 2 and all(p["fix"] and p["check"] for p in r["problems"])
    assert [p["kind"] for p in r["notes"]] == ["paths"]


def test_the_same_result_on_several_pages_is_one_problem():
    r = quality.problems([finding("Theme X - Path Disclosure", "low", at=f"http://a.test/{i}") for i in range(4)]
                         + [finding("Theme X - Path Disclosure", "low", at="http://b.test/1")])
    assert sorted(len(p["places"]) for p in r["problems"]) == [1, 4]


def test_end_of_life_is_a_problem_once_for_each_product():
    r = quality.problems([
        finding("PHP End-of-Life - Detect", "info", at="http://a.test/1"),
        finding("PHP End-of-Life - Detect", "info", at="http://a.test/2"),
        finding("WordPress End-of-Life - Detect", "info", at="http://a.test/"),
        finding("Web service http://a.test [200]: Home", "info", "httpx", "http://a.test", evidence="Technologies: PHP:7.2.34")],
        today=TODAY)
    assert sorted(p["title"] for p in r["problems"]) == [
        "PHP 7.2 no longer gets security updates (since November 2020)", "WordPress End-of-Life - Detect"]


def test_dismissed_findings_are_left_out_and_take_what_follows_from_them():
    findings = lab("dvwa")["findings"]
    for f in findings:
        if f["engine"] in ("httpx", "nmap") or "/login.php" in f["title"]:
            f["review_status"] = "false_positive"
    titles = [p["title"] for p in quality.problems(findings, today=TODAY)["problems"]]
    assert not any("encrypted" in t or "no longer gets" in t for t in titles) and titles


def test_confidence():
    def conf(f):
        r = quality.problems([f])
        return (r["problems"] or r["notes"])[0]["confidence"]

    assert conf(finding("Some template hit")) == "likely"
    assert conf(finding("Some template hit", review_status="confirmed")) == "confirmed"
    assert conf(finding("Some hit", priority={"tier": "P1", "score": 90, "signals": {"exploit_confirmed": True}})) == "confirmed"
    assert conf(finding("Vulnerable to Heartbleed", "critical", engine="sslyze", cve="CVE-2014-0160")) == "confirmed"


@pytest.mark.parametrize("text,day,expected", [
    ("Apache/2.4.25 (Debian)", TODAY, 1), ("Apache httpd 2.4.41 (Ubuntu)", TODAY, 1),
    ("Apache/2.4.41 (Ubuntu)", dt.date(2024, 1, 1), 0),   # still supported then
    ("Apache/2.4.25 (Unix)", TODAY, 0),                   # says nothing about the system
    ("Apache/2.4.62 (Debian)", TODAY, 0), ("Apache/2.2.15 (CentOS)", TODAY, 1),
    ("PHP/7.4.33", TODAY, 1), ("PHP:8.4.1", TODAY, 0), ("OpenSSL/1.0.2k", TODAY, 1), ("OpenSSL/3.0.2", TODAY, 0),
])
def test_software_past_its_support(text, day, expected):
    assert len(quality._out_of_support(text, day)) == expected


def test_login_page_without_encryption_only_on_http():
    page = "Web service {0} [200]: Login"
    for url, n in (("http://a.test", 1), ("https://a.test", 0)):
        r = quality.problems([finding(page.format(url), "info", "httpx", url, evidence=f"Status: 200\nFinal URL: {url}/login")])
        assert sum("not encrypted" in p["title"] for p in r["problems"]) == n


# ---- what was not checked ------------------------------------------------

def area(cov, name):
    return next(a for a in cov["areas"] if a["area"] == name)


def test_coverage_says_the_login_was_in_the_way():
    d = lab("dvwa")
    cov = quality.coverage(d["scan"], d["findings"])
    assert area(cov, "Pages behind the login")["state"] == "not"
    d["scan"]["options"]["auth"] = {"headers": ["Cookie"], "header_count": 1}
    assert "did not work" in area(quality.coverage(d["scan"], d["findings"]), "Pages behind the login")["detail"]


def test_coverage_of_a_tool_that_did_not_finish():
    d = lab("heartbleed")
    for run in d["scan"]["runs"]:
        if run["engine"] == "sslyze":
            run["status"] = "timed_out"
        if run["engine"] == "nuclei":
            run["status"], run["error"] = "failed", "exit 1"
    d["scan"]["runs"] = [r for r in d["scan"]["runs"] if r["engine"] != "ffuf"]
    cov = quality.coverage(d["scan"], d["findings"])
    assert {"Encryption (TLS)", "Known weaknesses", "Hidden files and folders"} <= set(cov["not_checked"])
    assert "ran out of time" in area(cov, "Encryption (TLS)")["detail"]


def test_a_login_page_found_by_the_crawler_counts():
    d = lab("heartbleed")
    crawl = next(f for f in d["findings"] if f["engine"] == "katana")
    crawl["evidence"] += "\nhttps://172.19.0.2:443/account/sign-in"
    assert "sign-in" in area(quality.coverage(d["scan"], d["findings"]), "Pages behind the login")["detail"]


# ---- reports and the API --------------------------------------------------

def report_data(name="dvwa"):
    d = lab(name)
    return {**d, "scan": {**d["scan"], "started_at": None, "finished_at": None}, "assets": [], "version": "x",
            "generated_at": "2026-12-25T08:00:00+00:00", "coverage": quality.coverage(d["scan"], d["findings"])}


def test_reports_show_problems_fixes_and_gaps():
    import io

    from docx import Document

    page = reporting.build_html(report_data())
    doc = Document(io.BytesIO(reporting.build_docx(report_data())))
    word = "\n".join([p.text for p in doc.paragraphs] + [c.text for t in doc.tables for row in t.rows for c in row.cells])
    for text in (page, word):
        assert text.count("Security headers are missing") == 1
        for want in ("How to fix it", "Check the fix", "Pages behind the login", "Not checked", "Also observed"):
            assert want in text, want


def _finished_scan(app_client):
    scan_id = app_client.post("/api/scans", json={"target": "target.test", "engines": ["httpx", "nuclei"]}).json()["id"]
    with session_scope() as s:
        scan = s.get(Scan, scan_id)
        scan.status = "completed"
        for r in s.scalars(select(EngineRun).where(EngineRun.scan_id == scan_id)):
            r.status = "completed"
        for i, h in enumerate(("content-security-policy", "x-frame-options")):
            s.add(Finding(scan_id=scan_id, engine="nuclei", target="target.test", severity="info", cve="", category="",
                          title=f"HTTP Missing Security Headers ({h})", description="", evidence="",
                          matched_at="http://target.test", finding_key=f"q{i}", fingerprint=f"q{i}"))
        s.add(Finding(scan_id=scan_id, engine="httpx", target="target.test", severity="info", cve="", category="",
                      title="Web service http://target.test [200]: Sign in", description="", matched_at="http://target.test",
                      evidence="Status: 200\nServer: Apache/2.4.25 (Debian)", finding_key="q9", fingerprint="q9"))
        s.commit()
    return scan_id


def test_problems_api_and_report(app_client, engagement):
    scan_id = _finished_scan(app_client)
    r = app_client.get(f"/api/scans/{scan_id}/problems").json()
    assert [p["kind"] for p in r["problems"]].count("headers") == 1
    assert {"login-cleartext", "old-software", "headers"} <= {p["kind"] for p in r["problems"]}
    assert all("findings" not in p and p["finding_ids"] for p in r["problems"])
    assert "Pages behind the login" in r["coverage"]["not_checked"]
    assert app_client.get("/api/scans/nope/problems").status_code == 404
    for fmt in ("html", "docx", "retest"):
        assert app_client.get(f"/api/scans/{scan_id}/report?format={fmt}").status_code == 200


# ---- a scan with a login must not log itself out ---------------------------

@pytest.fixture()
def login_site():
    spec = importlib.util.spec_from_file_location("login_site", HERE.parent / "lab" / "login_site.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    server = mod.make_server(0, "good")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", server.state
    server.shutdown()


def _check(url, headers, between=lambda: None):
    before = logincheck.start([url], headers)
    between()
    (f,) = logincheck.finish(before, headers)
    d = lab("heartbleed")
    d["scan"]["options"]["auth"] = {"headers": ["Cookie"], "header_count": 1}
    return f, area(quality.coverage(d["scan"], [*d["findings"], {"engine": "httpx", "title": f.title}]), "Pages behind the login")


def test_login_check(login_site):
    url, state = login_site
    good = ["Cookie: session=good"]
    f, cov = _check(url, good)
    assert "worked to the end" in f.title and cov["state"] == "checked" and state["signed_in"]
    f, cov = _check(url, ["Cookie: session=wrong"])
    assert "not accepted" in f.title and cov["state"] == "not"
    f, cov = _check(url, good, lambda: state.update(signed_in=False))
    assert "stopped working" in f.title and cov["state"] == "partly"
    assert "good" not in f.title + f.description + f.evidence


def test_login_check_does_not_guess(login_site):
    # A page that is the same for everyone, and a site that can't be reached.
    for url in (login_site[0] + "/login", "http://127.0.0.1:1"):
        f, cov = _check(url, ["X-Key: 1"])
        assert "worked" not in f.title and cov["state"] != "checked"
    assert logincheck.start(["http://127.0.0.1:1"], []) == {}


def test_nuclei_leaves_out_checks_that_log_out(tmp_path, monkeypatch):
    from elucetic.engines import projectdiscovery as pd

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    assert pd._logout_templates() == []
    folder = tmp_path / "nuclei-templates"
    folder.mkdir()
    for name, line in {"ends-login": '- "{{BaseURL}}/user/logout?next=x"', "raw-one": "GET /a.php?action=logout HTTP/1.1",
                       "harmless": '- "{{BaseURL}}/login"', "words": "description: does not log out"}.items():
        (folder / f"{name}.yaml").write_text(f"id: {name}\n\nhttp:\n  {line}\n")
    assert pd._logout_templates() == ["ends-login", "raw-one"]


def test_zap_and_nuclei_header_findings_merge():
    r = quality.problems([
        finding("HTTP Missing Security Headers (content-security-policy)", "info", "nuclei", "http://a.test"),
        finding("Content Security Policy (CSP) Header Not Set", "medium", "zap", "http://a.test"),
        finding("Missing Anti-clickjacking Header", "medium", "zap", "http://a.test"),
        finding("X-Content-Type-Options Header Missing", "low", "zap", "http://a.test")])
    headers = [p for p in r["problems"] if p["kind"] == "headers"]
    assert len(headers) == 1 and set(headers[0]["engines"]) == {"nuclei", "zap"}
    assert headers[0]["severity"] == "medium"


def test_zap_active_scan_marks_forms_checked():
    d = lab("heartbleed")
    d["scan"]["engines"].append("zap")
    d["scan"]["runs"].append({"engine": "zap", "status": "completed", "error": ""})
    assert area(quality.coverage(d["scan"], d["findings"]), "Forms and input fields")["state"] == "checked"
    d["scan"]["runs"][-1] = {"engine": "zap", "status": "failed", "error": "OWASP ZAP was not found."}
    cov = area(quality.coverage(d["scan"], d["findings"]), "Forms and input fields")
    assert cov["state"] == "not" and "not installed" in cov["detail"]


def test_one_file_seen_by_several_checks_is_one_problem():
    r = quality.problems([finding("/.env [200]", "high", "ffuf", "http://a.test/.env"),
                          finding("Generic Env File Disclosure", "high", at="http://a.test/.env"),
                          finding("Laravel - Sensitive Information Disclosure", "high", at="http://a.test/.env"),
                          finding("/.git/config [200]", "high", "ffuf", "http://a.test/.git/config")])
    assert sorted(p["title"].split(": ")[1] for p in r["problems"]) == ["/.env", "/.git/config"]


def test_ports_that_did_not_answer_are_not_called_checked():
    d = lab("heartbleed")
    nmap = next(f for f in d["findings"] if f["engine"] == "nmap")
    nmap["title"] = "No ports responded: host unreachable or fully firewalled"
    assert area(quality.coverage(d["scan"], d["findings"]), "Open ports")["state"] == "not"
    assert "web firewall" not in str([p["title"] for p in quality.problems([nmap])["notes"]])


def test_crawler_leaves_the_logout_link_alone(tmp_path):
    from pathlib import Path as P

    from elucetic.engines.base import EngineContext
    from elucetic.engines.ffuf import FfufEngine
    from elucetic.engines.projectdiscovery import KatanaEngine, NucleiEngine

    up = {"live_urls": ["http://target.test"], 
          "crawled_urls": [f"http://target.test/{x}" for x in ("logout.php", "a", "blog", "user/signout")]}

    def make(headers, **options):
        return EngineContext(target="target.test", host="target.test", is_ip=False, workdir=tmp_path,
                             wordlist=P("w.txt"), options=options, upstream=up, auth_headers=headers)

    assert "-cos" in KatanaEngine().build_command(make(["Cookie: a=b"]), P("katana"))
    assert "-cos" not in KatanaEngine().build_command(make([]), P("katana"))
    cmd = NucleiEngine().build_command(make(["Cookie: a=b"], scan_crawled=True), P("nuclei"))
    assert [c for c in cmd if c.startswith("http")] == ["http://target.test", "http://target.test/a", "http://target.test/blog"]
    (tmp_path / "w.txt").write_text("admin\nlogout\nblog\n")
    for headers, kept in ((["Cookie: a=b"], False), ([], True)):
        c = make(headers)
        c.wordlist = tmp_path / "w.txt"
        FfufEngine().build_command(c, P("ffuf"))
        words = (tmp_path / "ffuf-words.txt").read_text().split()
        assert ("logout" in words) is kept and {"admin", "blog"} <= set(words)
