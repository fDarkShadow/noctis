#!/usr/bin/env python3
"""HTTP forward proxy mock (no CVE).

HTTPPROXY_MODE
  vuln     proxy: an absolute-URI request gets 200 with Via / X-Cache headers and the example.com page; a plain
           origin-form request gets 404 without proxy headers
  deny     proxy that refuses: absolute-URI request gets 403 with an error page quoting the URL (still a proxy)
  reverse  CDN / reverse proxy: Via and X-Cache on every reply, absolute URIs treated like any path (control must
           suppress it)
  echo     origin server printing the raw request line in its 404 page (not a proxy)
  patched  plain origin server: 404 for everything, no proxy headers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HTTPPROXY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        absolute = self.path.startswith("http://")
        if MODE == "reverse":
            return self._send(404, "Not found", [("Via", "1.1 cdn-edge"), ("X-Cache", "MISS")])
        if MODE == "vuln" and absolute:
            return self._send(200, "<html><body><h1>Example Domain</h1></body></html>",
                              [("Via", "1.1 proxy.example.net (squid/5.7)"), ("X-Cache", "MISS from proxy")])
        if MODE == "deny" and absolute:
            return self._send(403, '<html><body>ERR_ACCESS_DENIED while retrieving the URL: <a href="%s">%s</a></body></html>'
                              % (self.path, self.path))
        if MODE == "echo":
            return self._send(404, "Not found: GET %s" % self.path)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
