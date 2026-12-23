#!/usr/bin/env python3
"""Northstar CVE-2026-88391 mock: the H2 web console in front of the sa account.

NS_MODE=vuln accepts sa with an empty password; patched has a password. NS_GENERIC=1 is another application with the same open console. NS_NO_REMOTE=1 is a vulnerable release
whose console refuses remote connections (Spring Boot default).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("NS_MODE", "patched") == "vuln"
GENERIC = os.environ.get("NS_GENERIC", "") == "1"
NO_REMOTE = os.environ.get("NS_NO_REMOTE", "") == "1"
DB = "jdbc:h2:file:./data/storage"
JSID = "0123456789abcdef0123456789abcdef"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, "<title>Demo app</title>" if GENERIC else "<title>Northstar盈富量化平台</title>")
        elif path == "/h2-console/" and NO_REMOTE:
            self._send(200, "<title>H2 Console</title>Sorry, remote connections ('webAllowOthers') are disabled.")
        elif path == "/h2-console/":
            self._send(200, f"<title>H2 Console</title><script>location.href='login.jsp?jsessionid={JSID}';</script>")
        elif path == "/h2-console/logout.do":
            self._send(200, "<title>H2 Console</title>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        if NO_REMOTE or parse_qs(url.query).get("jsessionid") != [JSID]:
            self._send(404, "Not found")
        elif url.path == "/h2-console/login.do":
            good = VULN and form.get("user") == ["sa"] and form.get("password") == [""] and form.get("url") == [DB]
            self._send(200, '<frame src="query.jsp">' if good else "<div class='error'>Wrong user name or password</div>")
        elif url.path == "/h2-console/query.do" and VULN:
            match = re.fullmatch(r"SELECT (\d+)\*(\d+) AS NOCTIS", form.get("sql", [""])[0])
            product = int(match.group(1)) * int(match.group(2)) if match else ""
            self._send(200, f"<table><tr><th>NOCTIS</th></tr><tr><td>{product}</td></tr></table>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
