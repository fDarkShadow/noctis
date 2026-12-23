#!/usr/bin/env python3
"""Juggle H2 console (CVE-2026-67208). The patched mode has a changed database password; other = a foreign page."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("JUGGLE_MODE", "patched")
SID = "73ef0bf3439215017dbc5b0855b31198"
DB = "jdbc:h2:file:/home/juggle/data/db_juggle"
LOGGED = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        return parse_qs(urlsplit(self.path).query).get("jsessionid", [""])[0]

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            self._send(200, "<html><title>Welcome</title></html>")
        elif path == "/h2-console/":
            self._send(200, "<html><head><title>H2 Console</title><script>location.href = "
                            f"'login.jsp?jsessionid={SID}';</script></head></html>")
        elif path == "/h2-console/logout.do":
            LOGGED.discard(self._sid())
            self._send(200, "<html><title>H2 Console</title></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        path = urlsplit(self.path).path
        if MODE == "other" or self._sid() != SID:
            self._send(404, "Not found")
        elif path == "/h2-console/login.do":
            if form.get("url") != DB:
                self._send(200, '<title>H2 Console</title><div class="error">Database not found [90149]</div>')
            elif MODE == "vuln" and form.get("user") == "sa" and form.get("password") == "juggle":
                LOGGED.add(SID)
                self._send(200, '<title>H2 Console</title><frameset><frame src="query.jsp"/></frameset>')
            else:
                self._send(200, '<title>H2 Console</title><div class="error">Wrong user name or password [28000]</div>')
        elif path == "/h2-console/query.do" and SID in LOGGED:
            m = re.fullmatch(r"SELECT (\d+)\*(\d+) AS NOCTIS", form.get("sql", ""))
            result = f"<tr><th>NOCTIS</th></tr><tr><td>{int(m.group(1)) * int(m.group(2))}</td></tr>" if m else ""
            self._send(200, f"<table>{result}</table>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
