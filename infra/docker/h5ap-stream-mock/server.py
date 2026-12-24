#!/usr/bin/env python3
"""WordPress with HTML5 Audio Player (CVE-2025-13999).

H5AP_MODE: vuln (2.5.1), patched (2.5.2), absent (plugin not installed) or echo (catch-all server).
H5AP_VERSION overrides the readme version; H5AP_NO_PLAYER=1 publishes no radio player page.
"""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("H5AP_MODE", "patched")
NONCE = "1a2b3c4d5e"
PATCHED_NONCE = "f0e1d2c3b4"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}

    def _fetch(self, url):
        if url.startswith(("http://", "https://")):
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except Exception:
                pass

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<pre>" + self.requestline + "</pre>")
        path = urlparse(self.path).path
        if path == "/wp-content/plugins/html5-audio-player/readme.txt" and MODE != "absent":
            version = os.environ.get("H5AP_VERSION", "2.5.1" if MODE == "vuln" else "2.5.2")
            return self._send(200, "=== HTML5 Audio Player - The Ultimate No-Code Podcast ===\nStable tag: " + version + "\n", "text/plain")
        if path == "/":
            return self._send(200, '<html><body><a href="/radio/">radio</a></body></html>')
        if path == "/radio/" and MODE != "absent" and not os.environ.get("H5AP_NO_PLAYER"):
            nonce = NONCE if MODE == "vuln" else PATCHED_NONCE
            return self._send(200, '<html><head><style>' + ' ' * 40000 + '</style></head><body><div\n    id="h5ap-player-1"\n    data-id="h5ap-player-1"\n'
                              '    data-attributes="{&quot;a&quot;:1}"\n    data-nonce="' + nonce + '"\n'
                              '    class="wp-block-h5ap-radio-player"></div></body></html>')
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if MODE == "echo":
            return self._send(200, "<pre>" + self.requestline + "</pre>")
        if urlparse(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "absent" \
                or form.get("action") != "h5ap_get_stream_data":
            return self._send(400, "0")
        # 2.5.2 only accepts its own nonce action and allow-listed domains
        if MODE != "vuln" or form.get("nonce") != NONCE:
            return self._send(200, '{"success":false,"data":"Invalid nonce"}', "application/json")
        self._fetch(form.get("url", ""))
        self._send(200, '{"success":true,"data":{"trackTitle":false}}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
