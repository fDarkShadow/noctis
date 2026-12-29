#!/usr/bin/env python3
"""WonderCMS home page mock (CVE-2026-160192).

MOCK_MODE: vuln (password line left on the home page), legacy (older wording), patched (line removed),
echo (every path serves the page with the line), other (the same sentence without the product markers).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
INTRO = "<h1>Welcome to your website</h1>\n\n"
LINE = "<p>Your password for editing everything is: <b>Xk3pQ9ab</b></p>\n\n"
LEGACY = '<h4><a href="http://site/loginURL">Click here to login</a> Your password is: <b>admin123</b></a></h4>\n\n'
TAIL = ("<p>To install an awesome editor, open Settings/Plugins and click Install Summernote.</p>\n"
        "<footer>Powered by <a href=\"https://wondercms.com\">WonderCMS</a></footer>")


def page(body):
    return "<!DOCTYPE html><html><head><title>Website title - Home</title></head><body>" + body + "</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            self._send(200, page(INTRO + LINE + TAIL))
        elif self.path != "/":
            self._send(404, page("<center><h1>404 - Page not found</h1></center>"))
        elif MODE == "vuln":
            self._send(200, page(INTRO + LINE + TAIL))
        elif MODE == "legacy":
            self._send(200, page(INTRO + LEGACY + TAIL))
        elif MODE == "other":
            self._send(200, page(LINE))
        else:
            self._send(200, page(INTRO + TAIL))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
