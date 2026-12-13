#!/usr/bin/env python3
"""Cryptographp cfg LFI mock. CG_MODE: vuln (cfg=verifier.php includes a file that redeclares -> PHP error, under /crypt),
patched (cfg checked against the default file), echo (error printed for every cfg -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("CG_MODE", "patched")
ERR = b"<br />\n<b>Fatal error</b>:  Cannot redeclare dsp_cryptographp() in /var/www/crypt/cryptographp.inc.php on line 12<br />\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/crypt/cryptographp.inc.php":
            return self._send(404, b"Not found")
        cfg = (parse_qs(u.query).get("cfg") or [""])[0]
        if MODE == "echo" or (MODE == "vuln" and cfg == "verifier.php"):
            return self._send(200, ERR)
        self._send(200, b"GIF89a\x01\x00\x01\x00", "image/gif")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
