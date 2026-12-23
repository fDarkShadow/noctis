#!/usr/bin/env python3
"""WordPress REST API Log. Modes: vuln, closed (affected release, route closed), patched, other, catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RESTLOG_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if MODE == "catchall":
            return self._send(200, "[]")
        if url.path == "/" and route == "/wp/v2/wp-rest-api-log" and MODE == "vuln":
            return self._send(200, '[{"id":16,"type":"wp-rest-api-log"}]')
        if url.path == "/wp-content/plugins/wp-rest-api-log/readme.txt" and MODE != "catchall":
            tag = {"vuln": "1.7.1", "closed": "1.7.1"}.get(MODE, "1.7.2")
            name = "Another Logger" if MODE == "other" else "REST API Log"
            return self._send(200, "=== " + name + " ===\nStable tag: " + tag + "\n", "text/plain")
        return self._send(404, '{"code":"rest_no_route","message":"No route was found."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
