#!/usr/bin/env python3
"""WordPress admin-ajax.php + TranslatePress readme mock (CVE-2026-19632).

TRP_19632_MODE
  vuln      3.3.1: the nopriv handler is registered (403 -1 without a nonce)
  patched   3.3.2: not registered for visitors (400 0)
  blocked   3.3.1 with admin-ajax.php forbidden: only the readme tells
  catchall  patched build behind a filter answering 403 -1 to every admin-ajax action
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("TRP_19632_MODE", "patched")
VERSION = "3.3.2" if MODE in ("patched", "catchall") else "3.3.1"
README = f"""=== TranslatePress - Translate Multilingual sites with AI Translation ===
Contributors: cozmoslabs
Stable tag: {VERSION}

== Changelog ==
= {VERSION} =
* Fix.
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/translatepress-multilingual/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif MODE == "blocked":
            self._send(403, "<html>Forbidden</html>", "text/html")
        elif MODE == "catchall" or (MODE == "vuln" and form.get("action") == ["trp_get_translations_regular"]):
            self._send(403, "-1")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
