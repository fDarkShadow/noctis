#!/usr/bin/env python3
"""Apache Tomcat default documentation / example files mock (no CVE).

TOMCAT_FILES_MODE
  vuln     the stock docs and example pages answer with their page text
  patched  docs and examples removed: 404
  blanket  honeypot: every path answers with a stock page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TOMCAT_FILES_MODE", "patched")
PAGES = {
    "/tomcat-docs/index.html": "<html><title>The Jakarta Project</title><h1>Documentation Index</h1></html>",
    "/examples/servlets/index.html": "<html><h1>Servlet Examples with Code</h1><a>Servlet API</a></html>",
    "/examples/servlet/SnoopServlet": "<html><h1>Snoop Servlet</h1><td>Servlet Name</td></html>",
    "/examples/jsp/snp/snoop.jsp": "<html><h1>JSP Request Method</h1><td>Servlet path</td></html>",
    "/examples/jsp/index.html": "<html><h1>Java Server Pages</h1><p>session scoped beans</p></html>",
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
        p = self.path.split("?")[0]
        if MODE == "blanket":
            return self._send(200, PAGES["/tomcat-docs/index.html"])
        if MODE == "vuln" and p in PAGES:
            return self._send(200, PAGES[p])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
