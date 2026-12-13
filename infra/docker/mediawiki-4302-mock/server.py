#!/usr/bin/env python3
"""MediaWiki mock — CVE-2013-4302 (api.php JSONP CSRF token disclosure).

MEDIAWIKI_MODE:
  vuln       POST /w/api.php action=login&format=json&callback=X answers
             X({"login":{"result":"NeedToken","token":"<hex>",...}}).
  patched    the callback is refused (plain JSON, no wrapping, no token).
  reflector  not MediaWiki: the POST body is echoed back.
MediaWiki is served under /w.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDIAWIKI_MODE", "patched")
BASE = "/w"
TOKEN = "d41d8cd98f00b204e9800998ecf8427e"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        if MODE == "reflector":
            return self._send(200, raw)
        if urlsplit(self.path).path != BASE + "/api.php":
            return self._send(404, "Not Found")
        q = parse_qs(raw)
        if q.get("action") != ["login"] or q.get("format") != ["json"]:
            return self._send(400, "bad request")
        cb = q.get("callback", [""])[0]
        data = '{"login":{"result":"NeedToken","token":"%s","cookieprefix":"wiki","sessionid":"abc"}}' % TOKEN
        if MODE == "vuln" and cb:
            return self._send(200, "%s(%s)" % (cb, data), "text/javascript")
        # patched: callback ignored / refused, no token wrapped in script
        self._send(200, '{"error":{"code":"badcallback","info":"callback not allowed"}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
