#!/usr/bin/env python3
"""Team VCard generator mock. VCARD_MODE: vuln, patched, catch_all, echo, other."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("VCARD_MODE", "patched")
PREFIX = os.environ.get("VCARD_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, separators=(",", ":"))
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, self.path + " " + raw, "text/plain")
        if MODE == "other" or self.path != PREFIX + "/wp-content/plugins/team-vcard-generator/includes/VCard.php":
            return self._send(404, "Not found", "text/plain")
        photo = parse_qs(raw).get("photo", [""])[0]
        card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:noctis probe\r\n"
        if MODE == "catch_all" or (MODE == "vuln" and photo.endswith("/etc/passwd")):
            data = base64.b64encode(b"root:x:0:0:root:/root:/bin/bash\n").decode()
            card += "PHOTO;ENCODING=BASE64;TYPE=JPEG:%s\r\n" % data
        return self._send(200, card + "END:VCARD\r\n", "text/x-vcard")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
