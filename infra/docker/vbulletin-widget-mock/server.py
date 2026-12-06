#!/usr/bin/env python3
"""Mock for CVE-2020-17496 — vBulletin widget_tabbedcontainer_tab_panel (CVSS 9.8)
Ported from OpenVAS NASL 2020/vbulletin/gb_vbulletin_rce_vuln_aug20.nasl (GPL-2.0-only, Greenbone Community Feed).

Modes (VBULLETIN_MODE):
  vuln    — simulates the one effect the feed checks: for a widget_php subwidget
            whose code is  echo 'NOCTIS'.md5('<arg>');  it returns NOCTIS + the
            MD5 of <arg>, computed with hashlib. No PHP, no eval, no subprocess.
  patched — the renderer refuses the widget_php template (empty JSON template).
  echo    — honeypot / debug page: answers 200 and echoes the raw and the
            URL-decoded request back, evaluates nothing (the feed must stay clean).
"""
import hashlib
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VBULLETIN_MODE", "patched")

# 'NOCTIS'.md5('ARG')  inside the decoded PHP `code` parameter.
MD5_ECHO = re.compile(r"""['"]NOCTIS['"]\s*\.\s*md5\(\s*['"]([^'"]*)['"]\s*\)""")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def _echo(self, body=""):
        raw = f"{self.command} {self.path} {self.request_version}\r\n{self.headers}\r\n{body}"
        self._send(200, "<html><body><pre>" + raw + "</pre>\n"
                   + urllib.parse.unquote_plus(raw) + "</body></html>", ct="text/html")

    def do_GET(self):
        if MODE == "echo":
            self._echo()
            return
        self._send(404, "Not found")

    def do_POST(self):
        data = self._body()
        if MODE == "echo":
            self._echo(data)
            return
        if self.path == "/ajax/render/widget_tabbedcontainer_tab_panel":
            params = urllib.parse.parse_qs(data, keep_blank_values=True)
            template = params.get("subWidgets[0][template]", [""])[0]
            code = params.get("subWidgets[0][config][code]", [""])[0]
            if MODE == "vuln" and template == "widget_php":
                m = MD5_ECHO.search(code)
                out = "NOCTIS" + hashlib.md5(m.group(1).encode()).hexdigest() if m else ""
                self._send(200, out, ct="text/html; charset=UTF-8")
            else:
                self._send(200, '{"template":"","errors":[]}', ct="application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
