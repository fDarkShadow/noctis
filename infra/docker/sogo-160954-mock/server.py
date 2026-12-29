#!/usr/bin/env python3
import base64
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("SOGO_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _inject(self):
        m = re.search(r"0xHIGHFLYxSOGo=basic%20([A-Za-z0-9%+/=]+)", self.headers.get("Cookie", ""))
        if not m:
            return
        key = base64.b64decode(unquote(m.group(1))).decode("latin-1").split(":", 1)[-1]
        # 5.12.13 ignores a key that is not base64, so nothing reaches the database.
        fn = "SLEEP" if VARIANT == "mysql" else "pg_sleep"
        s = re.search(r"^x' UNION SELECT .*\b%s\((\d+)\)" % fn, key)
        if s:
            time.sleep(min(int(s.group(1)), 10))

    def do_GET(self):
        if VARIANT == "other":
            time.sleep(6 if "Cookie" in self.headers else 0)
            return self._send(200, "<html><title>Portal</title><p>Version 5.0.1</p></html>")
        if self.path != "/SOGo/":
            return self._send(404, "Not found")
        if MODE == "vuln" and VARIANT not in ("no-delay", "sogo2"):
            self._inject()
        head = '<html><title sg-default="SOGo">SOGo</title><link rev="made" href="mailto:support@sogo.nu" />'
        if "Mozilla" not in self.headers.get("User-Agent", ""):
            return self._send(200, head + "<p>Your browser version is currently not supported.</p></html>")
        if VARIANT == "sogo2":
            # SOGo 2.x names the about box differently.
            return self._send(200, head + '<div id="aboutBox" style="display:none;">\n'
                              '<p>Version 2.3.23 <span class="buildDate">(202610010000)</span></p></div></html>')
        version = "5.12.12" if MODE == "vuln" else "5.12.13"
        self._send(200, head + '<script id="aboutBox.html" type="text/ng-template">\n<md-dialog>\n'
                   '<p><a href="http://sogo.nu/" target="_new">sogo.nu</a></p>\n'
                   '<p>Version %s (202610010000)</p>\n</md-dialog></script></html>' % version)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
