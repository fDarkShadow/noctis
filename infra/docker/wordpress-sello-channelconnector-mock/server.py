#!/usr/bin/env python3
"""WordPress with Sello ChannelConnector (CVE-2025-52754). SELLO_MODE: vuln (changelog up to 1.6.2, as in the 1.6.3 package), patched (a later 1.7.0), other (another connector)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SELLO_MODE", "patched")
README = "/wp-content/plugins/sello-channelconnector/readme.txt"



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
        path = urlsplit(self.path).path
        if path == README:
            name = "Other Channel Connector" if MODE == "other" else "Sello ChannelConnector"
            newer = "= 1.7.0 =\n* Escape output\n\n" if MODE == "patched" else ""
            return self._send(200, f"=== {name} ===\nContributors: selloio\nStable tag: 5.8\n\n== Changelog ==\n\n{newer}= 1.6.2 =\n* Fix for new markets\n\n= 1.2.19 =\n* Fix\n\n== Upgrade Notice ==\n\n= 9.9 =\n", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
