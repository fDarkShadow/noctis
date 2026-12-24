#!/usr/bin/env python3
"""Mock of Music Sheet Viewer's "readfile" AJAX action (CVE-2025-25155). Modes: vuln (Linux file read),
windows, patched (action refuses other files), catchall (passwd for any request), other (no plugin)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("MSV_MODE", "patched")
BASE = os.environ.get("BASE", "")
README = BASE + "/wp-content/plugins/music-sheet-viewer/readme.txt"
AJAX = BASE + "/wp-admin/admin-ajax.php"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


def read(path):
    if MODE == "vuln" and path == "/etc/passwd":
        return PASSWD
    if MODE == "windows" and path.lower() == "c:/windows/win.ini":
        return WIN_INI
    return None


def answer(status, data):
    # PHP's json_encode escapes slashes.
    return json.dumps({"status": status, "data": data}, separators=(",", ":")).replace("/", "\\/")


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
        path = urlsplit(self.path).path
        if path == README and MODE != "other":
            self._send(200, "=== Music Sheet Viewer ===\nStable tag: trunk\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if urlsplit(self.path).path != AJAX or form.get("action") != ["readfile"]:
            self._send(400, "0")
            return
        url = form.get("url", [""])[0]
        if MODE in ("catchall", "other"):
            self._send(200, answer("success", PASSWD))
            return
        content = read(url)
        if content is None:
            self._send(200, answer("error", "file_get_contents(" + url + "): failed to open stream"))
        else:
            self._send(200, answer("success", content))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
