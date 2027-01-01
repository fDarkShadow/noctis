#!/usr/bin/env python3
"""WordPress with the Crypto Tool plugin (CVE-2024-9988 register, CVE-2024-9989 log_in).

CRYPTO_VERSION picks the plugin behaviour: 2.19 keeps register open but refuses other methods, 2.20 and later stub
register out. CRYPTO_NONCE=0 publishes no page token, CRYPTO_NONCE_AT moves it to another page, CRYPTO_DUP=1 refuses the first
token use of each method, CRYPTO_INACTIVE=1 and releases 3.x register no wallet action (CVE-2025-11986), CRYPTO_FIXED=1 is a patched copy still announcing its old version.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VERSION = os.environ.get("CRYPTO_VERSION") or ("2.18" if os.environ.get("CRYPTO_MODE") == "vuln" else "2.20")
MINOR = int(VERSION.split(".")[1])
NONCE_PAGE = os.environ.get("CRYPTO_NONCE", "1") == "1"
DUP = os.environ.get("CRYPTO_DUP") == "1"
NONCE_AT = os.environ.get("CRYPTO_NONCE_AT", "/?p=1")
FIXED = os.environ.get("CRYPTO_FIXED") == "1"
INACTIVE = os.environ.get("CRYPTO_INACTIVE") == "1"
NONCE = "359372260b"
TITLE = "Crypto" if VERSION.startswith("3.") or VERSION == "2.10" else "Crypto Tool"
README = f"=== {TITLE} ===\nContributors: odude\nStable tag: {VERSION}\n\nCryptocurrency wallet login.\n"
SEEN = set()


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
        if self.path == "/wp-content/plugins/crypto/README.txt":
            self._send(200, README, "text/plain")
        elif self.path in ("/", "/?p=1", "/?page_id=2"):
            script = ""
            if NONCE_PAGE and self.path == NONCE_AT:
                script = ('<script>var crypto_connectChainAjax = {"ajaxurl":"/wp-admin/admin-ajax.php",'
                          f'"nonce":"{NONCE}","crypto_network":"137"}};</script>')
            self._send(200, f"<!DOCTYPE html><html><head>{script}</head><body>Blog</body></html>")
        else:
            self._send(404, "Not found")

    def _reply(self, msg, error="false"):
        self._send(200, f'{{"error":{error},"msg":"{msg}","count":"0"}}', "application/json")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        q = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        # 3.0 removed the wallet action: WordPress answers 400 "0", as for an inactive plugin
        if VERSION.startswith("3.") or INACTIVE:
            self._send(400, "0")
            return
        if self.path != "/wp-admin/admin-ajax.php" or q.get("action") != "crypto_connect_ajax_process":
            self._send(400, "0")
            return
        method = q.get("method_name", "")
        if q.get("nonce") != NONCE:
            self._reply("Invalid nonce", "true")
        elif DUP and method not in SEEN:
            SEEN.add(method)
            self._reply("Duplicate request detected", "true")
        elif (MINOR >= 19 or FIXED) and method != "register":
            self._reply("Invalid method", "true")
        elif method == "register":
            # only the over-long name is ever answered: the check must not create or sign in accounts
            if MINOR >= 20:
                self._reply(q.get("param1", "")[:200])
            elif len(q.get("param1", "")) > 60:
                self._reply("User creation failed")
            else:
                self._reply("success")
        elif method == "log_in":
            self._reply("wrong")
        else:
            self._reply("Invalid method", "true")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
