#!/usr/bin/env python3
"""CVE-2024-4098: vuln (Windows), linux (old release, include fails), patched, other."""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SHARIFF_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        route = q.get("rest_route", [""])[0]
        host = self.headers.get("Host", "")
        if MODE == "other":
            return self._send(404, "Not found")
        if u.path == "/wp-content/plugins/shariff/readme.txt":
            v = "4.6.14" if MODE == "patched" else "4.6.13"
            return self._send(200, "=== Shariff Wrapper ===\nStable tag: %s\n" % v, "text/plain")
        if route == "/":
            home = ("http://" + host).replace("/", "\\/")
            return self._send(200, '{"name":"t","home":"%s"}' % home, "application/json")
        if route == "/shariff/v1/share_counts":
            url = urlsplit(q.get("url", [""])[0])
            if url.netloc != host:
                return self._send(400, '{"code":"domainnotallowed"}', "application/json")
            out = '{"timestamp":1,"url":"x","updated":1}'
            if MODE == "vuln" and q.get("services", [""])[0] == "/../../../../../wp-links-opml":
                out = '<?xml version="1.0"?>\n<opml version="1.0">\n<head></head>\n</opml>\n' + out
            return self._send(200, out, "application/json")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
