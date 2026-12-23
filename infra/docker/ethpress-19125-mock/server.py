#!/usr/bin/env python3
"""WordPress + EthPress mock (CVE-2026-19125). ETHPRESS_MODE: vuln (2.3.5), patched (2.3.6), other.

ETHPRESS_NO_TOKEN=1: the login page carries no token. Answers follow those of a real WordPress install.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("ETHPRESS_MODE", "patched")
VULN = MODE == "vuln"
VERSION = "2.3.5" if VULN else "2.3.6"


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
        if MODE == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if self.path == "/wp-content/plugins/ethpress/readme.txt":
            return self._send(200, f"=== EthPress - Web3 Login ===\nStable tag: {VERSION}\n", "text/plain")
        if self.path == "/wp-login.php":
            script = "" if os.environ.get("ETHPRESS_NO_TOKEN") else (
                '<script>var ethpressLoginWP = {"theme_mode":"light","loginNonce":"5100868989"};</script>')
            return self._send(200, f"<html><body><form id='loginform'></form>{script}</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            return self._send(200, '{"success":false}', "application/json")
        form = {k: v[0] for k, v in parse_qs(body).items()}
        if self.path != "/wp-admin/admin-ajax.php" or form.get("_ajax_nonce") != "5100868989":
            return self._send(403, "-1")
        message = "You have not registered on this site; we cannot log you in" if VULN else (
            f'Failed to verify signature remotely for address "{form.get("coinbase")}" and signature '
            f'"{form.get("signature")}"')
        data = {"success": False, "data": {"redirect": "/wp-admin/", "message": message}}
        return self._send(200, json.dumps(data, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
