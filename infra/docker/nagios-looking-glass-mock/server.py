#!/usr/bin/env python3
"""Nagios Looking Glass mock — /nlg/server/s3_download.php?filename=<file>&action=update (base64 file download).

NLG_MODE:
  vuln     filename=s3_config.inc.php returns the base64 config, other names an error text
  patched  the script is not served (404)
  always   every request returns the base64 config (honeypot, must stay clean)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("NLG_MODE", "patched")
CONFIG = base64.b64encode(b"<?php\n// configuration file for Network Looking Glass\n"
                          b"$cfg['ServerFeed_AuthUsername'] = 'feed';\n$cfg['ServerFeed_AuthPassword'] = 'secret';\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "patched" or u.path != "/nlg/server/s3_download.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        if "filename" not in q:
            return self._send(200, "No filename given")
        if MODE == "always" or q["filename"][0] == "s3_config.inc.php":
            return self._send(200, CONFIG)
        return self._send(200, "File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
