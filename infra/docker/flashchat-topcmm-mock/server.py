#!/usr/bin/env python3
"""123 Flash Chat TopCMM web server mock. FCH_MODE: vuln (the decoded request path is printed in the Error Information
page) | patched (path HTML-escaped) | echo (every page repeats a fixed script tag -> the plain control suppresses it) |
other (a different Server header)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("FCH_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = unquote(self.path)
        shown = path if MODE in ("vuln", "echo", "other") else html.escape(path)
        extra = "<script>x</script>" if MODE == "echo" else ""
        body = ("<html><body><h1>Error Information</h1>" + extra + "<p>Not found: " + shown + "</p></body></html>").encode()
        self.send_response(404)
        self.send_header("Server", "Apache" if MODE == "other" else "TopCMM Server")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
