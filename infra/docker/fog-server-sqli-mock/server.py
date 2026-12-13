#!/usr/bin/env python3
import os, re, base64, binascii
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode = os.environ.get("FOGSQLI_MODE", "patched")
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path != "/fog/service/updates.php":
            self._send(404, "Not found")
            return
        try:
            f = base64.b64decode(q.get("file", [""])[0]).decode("latin-1")
        except (binascii.Error, ValueError):
            f = ""
        m = re.search(r"UNION ALL SELECT NULL,NULL,0x([0-9a-f]+),NULL,NULL", f)
        if mode == "vuln" and m:
            self._send(200, bytes.fromhex(m.group(1)).decode("latin-1"))
        else:
            self._send(200, "#!db")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
