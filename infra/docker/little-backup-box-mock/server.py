#!/usr/bin/env python3
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LBB_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/cmd.php":
            return self._send(404, "Not found")
        q = parse_qs(url.query)
        a, b = q.get("PARAM1", [""])[0], q.get("PARAM2", [""])[0]
        if VARIANT == "other":
            return self._send(200, "<title>Search</title><ul><li>Results: %s &rarr; %s</li></ul>" % (a, b))
        if MODE != "vuln":
            a, b = html.escape(a), html.escape(b)
        self._send(200, "<!doctype html>\n<html><head><title>Little Backup Box</title></head><body>"
                   "<h1>Format</h1><ul class='danger'><li>Format: %s &rarr; %s</li></ul></body></html>" % (a, b))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
