#!/usr/bin/env python3
"""Mock of Sports Rankings and Lists' import_players.php (CVE-2025-25162). Modes: vuln (Linux file read),
windows, patched (script reads nothing), catchall (same rows for any file), other (no plugin)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SRL_MODE", "patched")
BASE = os.environ.get("BASE", "")
SCRIPT = BASE + "/wp-content/plugins/sports-rankings-lists/import_players.php"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


def read(path):
    if MODE == "vuln" and path == "/etc/passwd":
        return PASSWD
    if MODE == "windows" and path.lower() == "c:/windows/win.ini":
        return WIN_INI
    return None


def rows(content):
    out = ""
    for i, line in enumerate(content.splitlines()):
        first = html.escape(line.split(",")[0], quote=False)
        out += ('<li><input type="text" placeholder="Default Rank" name="wp_ranker_players[%d][default_rank]" '
                'value="%s" size="25" /></li>' % (i, first))
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(length).decode("utf-8", "replace"))

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        url = self._form().get("url", [""])[0]
        if urlsplit(self.path).path != SCRIPT or MODE == "other":
            self._send(404, "Not found")
        elif MODE == "catchall":
            self._send(200, rows(PASSWD))
        else:
            self._send(200, rows(read(url) or ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
