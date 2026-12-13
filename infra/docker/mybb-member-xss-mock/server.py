#!/usr/bin/env python3
"""MyBB member.php code XSS mock (no CVE).

MBB_MODE
  vuln      /member.php (also under /forum, /forums and /mybb) reflects code unescaped in a form field; other pages do not
  patched   the value is cut at the first quote
  catchall  every request reflects the code value unescaped (the absent-page control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MBB_MODE", "patched")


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

    def do_GET(self):
        u = urlsplit(self.path)
        name = parse_qs(u.query).get("code", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>Activate Account Powered By <a>MyBB Group</a> <input type=\"text\" class=\"textbox\" name=\"code\" value=\"" + name + "\"></html>")
        if u.path in ("/member.php", "/forum/member.php", "/forums/member.php", "/mybb/member.php"):
            shown = name if MODE == "vuln" else name.split('"')[0]
            return self._send(200, "<html>Activate Account Powered By <a>MyBB Group</a> <input type=\"text\" class=\"textbox\" name=\"code\" value=\"" + shown + "\"></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
