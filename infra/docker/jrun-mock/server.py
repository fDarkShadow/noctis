#!/usr/bin/env python3
"""Mock for Allaire/Macromedia JRun sample files (CVE-2000-0539, CVE-2000-0540).

Vuln: the default sample pages are served with their stock content:
  /cfanywhere/index.html     "CFML Sample"
  /docs/servlets/index.html  "JRun Servlet Engine"
  /jsp/index.html            "JRun Scripting Examples"
  /webl/index.html           "What is WebL"
Patched: the samples were removed, every path answers 404.
Catchall (JRUN_MODE=catchall): every path answers 200 with all the markers (a soft-404
page); the feed's random control path must suppress it.
Echo (JRUN_MODE=echo): every path answers 200 reflecting the request path only.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JRUN_MODE", "patched")
PAGES = {
    "/cfanywhere/index.html": "<html><head><title>CFML Sample</title></head><body>CFML Sample pages</body></html>",
    "/docs/servlets/index.html": "<html><head><title>JRun Servlet Engine</title></head><body>JRun Servlet Engine docs</body></html>",
    "/jsp/index.html": "<html><head><title>JRun Scripting Examples</title></head><body>JRun Scripting Examples</body></html>",
    "/webl/index.html": "<html><head><title>WebL</title></head><body><h1>What is WebL</h1></body></html>",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "vuln" and path in PAGES:
            return self._send(200, PAGES[path])
        if MODE == "catchall":
            return self._send(200, "<html>" + " ".join(PAGES.values()) + "</html>")
        if MODE == "echo":
            return self._send(200, "<html>You requested " + path + "</html>")
        self._send(404, "<h1>Not Found</h1>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
