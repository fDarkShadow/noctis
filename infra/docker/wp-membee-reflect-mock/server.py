#!/usr/bin/env python3
"""WordPress mock with the Membee Login iframe widget (CVE-2025-68844).

MEMBEE_MODE: "vuln" prints error_description raw, "patched" escapes it, "echo" is an unrelated server that prints
every parameter back unescaped, which no feed may report. MEMBEE_WIDGET=1 puts the login widget on the front page,
MEMBEE_VERSION serves the plugin readme (unset: no plugin file), MEMBEE_PREFIX moves WordPress to a subdirectory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MEMBEE_MODE", "patched")
WIDGET = os.environ.get("MEMBEE_WIDGET") == "1"
VERSION = os.environ.get("MEMBEE_VERSION", "")
PREFIX = os.environ.get("MEMBEE_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "echo":
            self._send(200, "<html><body>" + " ".join(query.values()) + "</body></html>")
        elif VERSION and url.path == PREFIX + "/wp-content/plugins/membees-member-login-widget/readme.txt":
            self._send(200, "=== Membee Login === \nContributors: x\nStable tag: " + VERSION + "\n",
                       "text/plain; charset=UTF-8")
        elif url.path == PREFIX + "/":
            widget = ""
            if WIDGET:
                if query.get("error"):
                    text = query.get("error_description", "")
                    widget = '<div id="membee-error-message">' + (text if MODE == "vuln" else html.escape(text)) + "</div>"
                widget += ('<script src="https://memberservices.membee.com/feeds/Login/LoginFrameScript.ashx?'
                           'clientid=1&appid=1" type="text/javascript"></script>')
            self._send(200, "<!DOCTYPE html><html><body>" + widget + "</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
