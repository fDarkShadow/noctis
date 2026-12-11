#!/usr/bin/env python3
# Mock for the Struts 2.2.1 / XWork error-page issues (S2-006: CVE-2011-1772
# reflected XSS in the error page, CVE-2011-2088 devMode stack trace disclosure).
# The app lives under STRUTS_BASE (default /struts2-showcase, "" = ROOT).
#
# STRUTS_1772_MODE=vuln:         devMode error page ("Stacktraces") echoing the
#                                action name RAW (unescaped) -> QoD 75
# STRUTS_1772_MODE=vuln_devmode: error page with "Stacktraces" but the action
#                                name is HTML-escaped -> QoD 70
# STRUTS_1772_MODE=patched:      plain 404, no stack traces
# STRUTS_1772_MODE=echo:         200 on every path, echoes the raw path but has
#                                no "Stacktraces" section (feed must stay silent)
import os
import re
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("STRUTS_1772_MODE", "patched")
BASE = os.environ.get("STRUTS_BASE", "/struts2-showcase")


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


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
        path = unquote(self.path.split("?", 1)[0])
        if MODE == "echo":
            self._send(200, "<html><body>You requested " + path + "</body></html>")
            return
        if MODE in ("vuln", "vuln_devmode") and path.startswith(BASE + "/") and path.endswith(".action"):
            name = path[len(BASE) + 1:-len(".action")]
            if "/" in name:  # a ROOT deployment has no sub-directories
                self._send(404, "<html><body><h1>HTTP Status 404</h1></body></html>")
                return
            shown = name if MODE == "vuln" else esc(name)
            self._send(404, (
                "<html><head><title>Struts Problem Report</title></head><body>"
                "<h2>Struts Problem Report</h2><p>Struts has detected an unhandled exception:</p>"
                "<h3>Messages:</h3><ol><li>There is no Action mapped for namespace / and action name "
                + shown + " associated with context path " + BASE + ".</li></ol>"
                "<h3>Stacktraces</h3><pre>"
                "ServletException: There is no Action mapped\n"
                "  at org.apache.struts2.dispatcher.Dispatcher.serviceAction(Dispatcher.java:520)\n"
                "</pre></body></html>"))
            return
        self._send(404, "<html><body><h1>HTTP Status 404</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
