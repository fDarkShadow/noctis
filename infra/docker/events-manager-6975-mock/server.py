#!/usr/bin/env python3
"""Events Manager calendar. EM_MODE: vuln | patched | other."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("EM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        value = parse_qs(url.query).get("calendar_header", [""])[0]
        if MODE == "other":
            return self._send(200, '<div class="em-cal-nav-%s">unrelated page</div>' % value.replace('"', '\\"'))
        if url.path == "/wp-admin/admin-ajax.php" and "ajaxCalendar=1" in url.query:
            # WordPress backslashes quotes in the request; 7.0.4 encodes the value.
            out = value.replace('"', '\\"')
            if MODE == "patched":
                out = html.escape(out)
            return self._send(200, '<div class="em em-calendar"><section class="em-cal-nav em-cal-nav-%s"></section></div>' % out)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
