#!/usr/bin/env python3
"""AVideo Encoder mock: sign-in page and objects/getImage.php (CVE-2026-29058)."""
import base64
import os
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AVENC_MODE", "patched")

LOGIN = """<!DOCTYPE html><html lang="en"><head><title>Encoder</title></head><body>
<form class="form-compact well form-horizontal" id="loginForm">
<label class="col-md-4 control-label">Streamer Site</label></form></body></html>"""

META = "\"'`$\\;|&(){}<>\n\r\0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if MODE == "other":
            self._send(200, "<html><head><title>Encoder</title></head><body>Video queue</body></html>")
        elif url.path == "/view/index.php":
            self._send(200, LOGIN)
        elif url.path == "/objects/getImage.php":
            param = urllib.parse.parse_qs(url.query).get("base64Url", [""])[0]
            target = base64.b64decode(param).decode("utf-8", "replace")
            self._send(200, "", "image/jpg")
            self.wfile.flush()
            if MODE == "vuln":
                # ffmpeg -i "<url>": the shell expands the empty substitution
                target = target.replace("$(:)", "")
            else:
                # 7.0 removes shell metacharacters before running ffmpeg
                target = "".join(c for c in target if c not in META)
            if target.startswith("http://"):
                try:
                    urllib.request.urlopen(target, timeout=5).close()
                except (OSError, ValueError):
                    pass
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
