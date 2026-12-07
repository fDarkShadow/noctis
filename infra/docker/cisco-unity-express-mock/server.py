#!/usr/bin/env python3
# Mock for Cisco Unity Express (CVE-2013-1114) — gui_pagenotableData reflected
# XSS on /Web/SA2/ScriptList.do.
#
# Vuln mode: the parameter is reflected into the page unescaped.
# Patched mode: the parameter is HTML-encoded (&gt;&lt;...).
# Other paths return 404 in both modes.
import html
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CUE_MODE", "patched") == "vuln"

PAGE = (
    "<html><head><title>Cisco Unity Express</title></head><body>"
    "<form name='com.cisco.aesop.vmgui.ScriptListForm' action='ScriptList.do'>"
    "<input type='hidden' name='gui_pagenotableData' value='{val}'>"
    "<table><tr><td>Scripts</td></tr></table></form></body></html>"
)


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
        u = urlsplit(self.path)
        if u.path == "/Web/SA2/ScriptList.do":
            val = parse_qs(u.query).get("gui_pagenotableData", [""])[0]
            if not VULN_MODE:
                val = html.escape(val, quote=True)
            self._send(200, PAGE.format(val=val))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
