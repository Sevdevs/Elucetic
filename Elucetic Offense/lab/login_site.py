#!/usr/bin/env python3
"""A small practice site whose weaknesses are all behind a login.

    python lab/login_site.py            # http://127.0.0.1:8080, this PC only

It shows whether a scan that was given a login really used it to the end.
Nothing here is real: the pages are fixed text and the site stores nothing.
Start it, scan it once without a login and once with the session cookie it
prints, export both scans as JSON and compare them:

    python lab/score.py login scan.json

Opening /logout ends the session for good, as on a real site. If a scan does
that, everything after it only sees the sign-in page.
"""
import argparse
import http.server
import re
import secrets

PAGES = {
    "/": '<h1>Home</h1><a href="/account">Account</a> <a href="/reports/">Reports</a> <a href="/tools/info.php">Info</a> '
         '<a href="/logout">Sign out</a>',
    "/account": '<h1>Account</h1><a href="/">Home</a> <a href="/logout">Sign out</a>',
    "/reports/": '<html><head><title>Index of /reports/</title></head><body><h1>Index of /reports/</h1>'
                 '<a href="../">../</a> <a href="2025.txt">2025.txt</a></body></html>',
    "/reports/2025.txt": "nothing to see",
    "/tools/info.php": "<html><head><title>PHP 7.4.33 - phpinfo()</title></head><body><h1>PHP Version 7.4.33</h1>"
                       "<h2>PHP Extension</h2><h2>PHP Extension Build</h2></body></html>",
    "/.git/config": "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://example.test/app.git\n",
    "/.env": "APP_ENV=production\nAPP_KEY=practice-only\nDB_PASSWORD=practice-only\n",
}
LOGIN = ('<html><head><title>Sign in</title></head><body><form method="post" action="/login"><input name="user">'
         '<input name="pass" type="password"><button>Sign in</button></form></body></html>')


def make_server(port: int, cookie: str) -> http.server.ThreadingHTTPServer:
    state = {"signed_in": True, "requests": 0, "after_logout": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = re.sub("/+", "/", self.path.split("?", 1)[0].split("#", 1)[0])  # as Apache and nginx do
            state["requests"] += 1
            state["after_logout"] += not state["signed_in"]
            mine = f"session={cookie}" in (self.headers.get("Cookie") or "")
            if path == "/login":
                return self._send(200, LOGIN)
            if not (mine and state["signed_in"]):
                return self._send(302, "", ("Location", "/login"))
            if path == "/logout":
                state["signed_in"] = False
                return self._send(302, "", ("Location", "/login"))
            if path in PAGES:
                return self._send(200, PAGES[path], kind="text/html" if PAGES[path].startswith("<") else "text/plain")
            self._send(404, "<h1>Not found</h1>")

        do_HEAD = do_GET

        def do_POST(self):
            self._send(403, "<h1>Not allowed</h1>")

        def _send(self, status, body, *headers, kind="text/html"):
            data = body.encode()
            self.send_response(status)
            for name, value in (("Content-Type", kind), ("Content-Length", str(len(data))), *headers):
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(data)
                except ConnectionError:  # the scanner hung up first
                    self.close_connection = True

        def log_message(self, *args):
            pass

    class Server(http.server.ThreadingHTTPServer):
        request_queue_size = 256

        def handle_error(self, request, client_address):
            pass  # scanners drop connections all the time

    server = Server(("127.0.0.1", port), Handler)
    server.state = state
    return server


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args()
    cookie = secrets.token_hex(12)
    server = make_server(args.port, cookie)
    print(f"Practice site: http://127.0.0.1:{args.port}\nSession cookie: session={cookie}\nCtrl+C stops it.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print(f"\n{server.state['requests']} requests, {server.state['after_logout']} of them after the session ended.")
