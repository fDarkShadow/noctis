#!/usr/bin/env python3
"""Mock for the Netscape/iPlanet /.perf monitor page at /.perf.

NSPERF_MODE
  vuln    : /.perf serves the status page.
  patched : the page is restricted (403).
  blanket : the page for every request.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NSPERF_MODE", "patched")
PAGE = '<html><body><pre>ns-httpd perf\nListenSocket ls1:\n  Address http://0.0.0.0:80\n  ActiveThreads 1</pre></body></html>'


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
        if MODE == "blanket" or (MODE == "vuln" and self.path == "/.perf"):
            self._send(200, PAGE)
        elif MODE == "patched" and self.path == "/.perf":
            self._send(403, "forbidden")
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
