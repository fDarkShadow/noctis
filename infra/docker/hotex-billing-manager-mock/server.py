#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("HOTEX_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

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
        if u.path == "/cgi-bin/hotspotlogin.cgi":
            reply = parse_qs(u.query, keep_blank_values=True).get("reply", [""])[0]
            # vulnerable: angle brackets are rewritten but the script text is kept
            shown = reply.replace("<", "_").replace(">", "_") if VULN_MODE else escape("")
            self._send(200, '<html><head><title>Hotspot Login</title></head><body>'
                            '<a href="#" onclick="hotspot_popup()"> Login</a>'
                            '<p class="err">%s</p></body></html>' % shown)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
