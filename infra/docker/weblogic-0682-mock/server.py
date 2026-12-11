#!/usr/bin/env python3
"""Mock of BEA WebLogic 5.1 /ConsoleHelp/ JSP source disclosure (CVE-2000-0682).

Vuln mode: /ConsoleHelp/default.jsp is served as text with its scriptlets; other paths 404.
Patched mode: the JSP is executed (rendered HTML, no scriptlet).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WEBLOGIC_MODE", "patched") == "vuln"
SOURCE = '<% String u = request.getParameter("user"); %>\n<html><body>Help <%= u %></body></html>'
RENDERED = "<html><body>Help</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/ConsoleHelp/default.jsp":
            self._send(200, SOURCE if VULN_MODE else RENDERED)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
