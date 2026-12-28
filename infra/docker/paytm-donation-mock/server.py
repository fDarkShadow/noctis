#!/usr/bin/env python3
"""WordPress with the Paytm Payment Donation plugin (CVE-2025-24635).

The donation page decodes `qdata` (base64 JSON) and prints `msg`: raw in vuln mode, escaped in patched mode.
PAYTM_PREFIX is the WordPress sub-directory. PAYTM_NO_PAGE=1 has no donation page (version test only).
PAYTM_OLD_README=1 keeps the affected readme on a patched page. PAYTM_OTHER=1 is another plugin with the same
release numbers and no donation form. PAYTM_ECHO=1 is another server echoing the decoded qdata on every path.
"""
import base64
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("PAYTM_MODE", "patched") == "vuln"
PREFIX = os.environ.get("PAYTM_PREFIX", "")
NO_PAGE = os.environ.get("PAYTM_NO_PAGE") == "1"
OLD_README = os.environ.get("PAYTM_OLD_README") == "1"
OTHER = os.environ.get("PAYTM_OTHER") == "1"
ECHO = os.environ.get("PAYTM_ECHO") == "1"


def readme():
    version = "2.3.1" if VULN_MODE or OLD_README else "2.3.2"
    title = "Paytm - Donation Plugin" if version == "2.3.1" else "Paytm Payment Donation"
    head = ("=== Some Other Plugin ===\nContributors: someone" if OTHER
            else f"=== {title} === \nContributors: integrationdevpaytm")
    return f"{head}\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Fixes.\n"


def message(params):
    try:
        return str(json.loads(base64.b64decode(params["qdata"][0]))["msg"])
    except (KeyError, ValueError, TypeError):
        return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        params = parse_qs(url.query)
        page = not (NO_PAGE or OTHER)
        if ECHO:
            self._send(200, "<html><body>" + message(params) + "</body></html>")
        elif url.path == PREFIX + "/" and "rest_route" in params:
            host = self.headers.get("Host", "localhost")
            link = f"http://{host}{PREFIX}/give/".replace("/", "\\/")
            self._send(200, f'[{{"link":"{link}"}}]' if page else "[]", "application/json")
        elif url.path == PREFIX + "/give/" and page:
            modal = ""
            if "qdata" in params:
                msg = message(params)
                modal = '<div id="myModal" class="modal">' + (msg if VULN_MODE else html.escape(msg)) + "</div>"
            self._send(200, f'<html><body>{modal}<form name="frmTransaction" method="post"></form></body></html>')
        elif url.path == PREFIX + "/wp-content/plugins/paytm-donation/readme.txt":
            self._send(200, readme(), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
