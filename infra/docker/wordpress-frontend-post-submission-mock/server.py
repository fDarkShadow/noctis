#!/usr/bin/env python3
"""Frontend Post Submission mock, CVE-2025-23638.

FPS_MODE: vuln (the form page prints ?status= unescaped), patched (escaped) or noform (no page shows the form)."""
import base64
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FPS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/frontend-post-submission/readme.txt":
            self._send(200, "=== Plugin Name ===\nStable tag: 4.2.2\n\nFrontend post submission without login\n", "text/plain")
        elif url.path == "/":
            link = "" if MODE == "noform" else '<a href="/submit/">Submit a post</a>'
            self._send(200, '<html><head><link rel="stylesheet" href="/wp-content/plugins/frontend-post-submission/css/style.css?ver=1">'
                            '</head><body>%s</body></html>' % link)
        elif url.path == "/submit/" and MODE != "noform":
            message = ""
            if "status" in query:
                # WordPress adds slashes to request values before plugins read them.
                value = query["status"][0].replace("'", "\\'")
                if MODE != "vuln":
                    value = html.escape(value)
                message = "<p class='message '" + value + "'>Something wrong, please try again</p>"
            self._send(200, "<html><body>" + message + '<form method="post" id="fpPostForm"></form></body></html>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
