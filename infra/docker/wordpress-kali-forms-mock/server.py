#!/usr/bin/env python3
"""Kali Forms mock (CVE-2026-3584). KALI_MODE: vuln, patched, other (another plugin's readme), noform (vulnerable
readme, no public form),
noreadme (vulnerable, readme denied)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KALI_MODE", "patched")
NONCE = "0123456789"
PAGE_ID = "7"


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
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/kali-forms/README.txt":
            if MODE == "noreadme":
                return self._send(403, "denied")
            name = "Some Other Plugin" if MODE == "other" else "Kali Forms \u2014 Contact Form & Drag-and-Drop Builder"
            version = "2.4.10" if MODE == "patched" else "2.4.9"
            return self._send(200, f"=== {name} ===\nStable tag: {version}\n", "text/plain; charset=UTF-8")
        if path == "/":
            return self._send(200, '<html><body class="home blog"><a href="/get-in-touch/">Contact</a></body></html>')
        if path in ("/get-in-touch/", "/contact/") and MODE not in ("noform", "other"):
            return self._send(200, '<html><head><link href="/wp-content/plugins/kali-forms/public/frontend.css"></head>'
                              f'<body class="page page-id-{PAGE_ID}"><script>var other = {{"ajax_nonce":"aaaaaaaaaa"}};</script>\n<script>var KaliFormsObject = '
                              f'{{"ajaxurl":"/wp-admin/admin-ajax.php","ajax_nonce":"{NONCE}"}};</script></body></html>')
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        data = {k: v[0] for k, v in parse_qs(body).items()}
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or data.get("action") != "kaliforms_form_process":
            return self._send(400, "0")
        if data.get("data[nonce]") != NONCE:
            return self._send(200, '{"error":"Sneaky sneaky"}')
        form = data.get("data[formId]", "")
        if (MODE in ("vuln", "noreadme") and re.fullmatch(r"\d+", form)
                and data.get("data[entryCounter]") == "var_dump" and data.get("data[thisPermalink]") == "wp_die"):
            return self._send(200, f"int({form})\n")
        self._send(200, '{"status":"ok","thank_you_message":""}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
