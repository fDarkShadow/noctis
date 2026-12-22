#!/usr/bin/env python3
"""SpeakOut! Email Petitions mock: SPK_MODE vuln (4.6.5) / patched (4.6.5.1) / other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SPK_MODE", "patched")
PREFIX = os.environ.get("SPK_MODE_PREFIX", "")
HIDE_README = os.environ.get("SPK_MODE_HIDE_README") == "1"
README = "=== SpeakOut! Email Petitions ===\nContributors: noctis\nStable tag: {}\n\nPetitions.\n"
PAGE = '<!doctype html><div id="confirmation"><div id="confirmation-content"><h2>Email Confirmation</h2><p>{}</p></div></div>'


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
        if MODE != "other" and not HIDE_README and url.path == PREFIX + "/wp-content/plugins/speakout/readme.txt":
            return self._send(200, README.format("4.6.5" if MODE == "vuln" else "4.6.5.1"), "text/plain")
        code = parse_qs(url.query).get("dkspeakoutconfirm")
        if url.path == PREFIX + "/" and code and MODE != "other":
            injected = MODE == "vuln" and "UNION SELECT 1" in code[0] and "WHERE 1=0" not in code[0]
            message = "Your signature has already been confirmed." if injected else "The confirmation code you provided is invalid."
            return self._send(200, PAGE.format(message))
        if url.path == PREFIX + "/":
            return self._send(200, "<html><title>Some blog</title></html>")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
