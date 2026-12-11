#!/usr/bin/env python3
# Mock for Apache Struts2 S2-020 (CVE-2014-0094): `class.classLoader...`
# parameters are bound onto the action's class loader. A non-numeric value for
# the int setter fails conversion; the action maps no `input` result, so the
# framework answers "No result defined for action ... and result input".
# Vuln mode:    only the real classLoader property chain triggers the error
#               (an unknown `Class.<x>` chain is silently ignored).
# Patched mode: 2.3.16.2 — `class.classLoader` parameters are excluded.
# Echo mode:    answers "No result defined for action" for ANY query parameter
#               (false-positive guard: the control request must reject it).
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("STRUTS_0094_MODE", "patched")
PATHS = ("/struts2-blank/example/HelloWorld.action", "/index.action")
PROP = "class.classloader.resources.dircontext.cacheobjectmaxsize"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path not in PATHS:
            return self._send(404, "Not found")
        params = urllib.parse.parse_qsl(u.query, keep_blank_values=True)
        err = False
        for name, value in params:
            if MODE == "echo":
                err = True
            elif MODE == "vuln" and name.lower() == PROP and not value.isdigit():
                err = True
        if err:
            return self._send(
                404,
                "<html><head><title>Struts Problem Report</title></head><body>"
                "<h2>No result defined for action "
                "com.opensymphony.xwork2.ActionSupport and result input</h2>"
                "</body></html>",
            )
        self._send(200, "<html><head><title>Struts2 Blank</title></head>"
                        "<body><h1>Hello World</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
