#!/usr/bin/env python3
"""Vvveb public script. Modes: vuln (1.0.8.6), vuln_docroot (served under /public), patched (1.0.9.0), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VVVEB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        head = "/**\n * Vvveb\n *\n * Copyright (C) 2021  Ziadin Givan\n */\n"
        body = head + "window.VvvebApp = window.VvvebApp || {};\nVvvebTheme.Ajax = {};\n"
        if MODE == "patched":
            body += "function escapeHtml(value) {}\nwindow.VvvebApp.escapeHtml = escapeHtml;\n"
        if MODE == "other":
            body = "window.App = {};\n"
        wanted = {"vuln_docroot": "/public/js/app.js", "vuln_subdir": "/vvveb/js/app.js"}.get(MODE, "/js/app.js")
        if self.path.split("?")[0] == wanted:
            self._send(200, body, "application/javascript")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
