#!/usr/bin/env python3
"""cPassMan uploadify.php upload + user_language include mock. Nothing is written to disk or executed: uploads
are kept in memory under the md5 of the file name and their PHP is emulated by matching
`print "NOCTIS".(A*B); die;`.

CPASSMAN_MODE:
  vuln     /cpassman/includes/libraries/uploadify/uploadify.php stores the upload; index.php with the
           user_language cookie pointing at it prints NOCTIS<A*B>
  patched  uploadify.php refuses the upload (403)
  echo     honeypot: stores uploads and serves their raw source in index.php (never evaluates it)
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CPASSMAN_MODE", "patched")
UPLOADS = {}
CODE = re.compile(r'<\?php print "NOCTIS"\.\((\d+)\*(\d+)\); die; \?>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n).decode("latin-1")
        if self.path != "/cpassman/includes/libraries/uploadify/uploadify.php":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "Forbidden")
        m = re.search(r'filename="([^"]+)";\r\nContent-Type: text/plain\r\n\r\n(.*?)\r\n--', data, re.S)
        if m:
            UPLOADS[hashlib.md5(m.group(1).encode()).hexdigest()] = m.group(2)
        self._send(200, "1")

    def do_GET(self):
        if self.path != "/cpassman/index.php":
            return self._send(404, "Not found")
        m = re.fullmatch(r"user_language=\.\./\.\./\.\./([0-9a-f]{32})%00", self.headers.get("Cookie") or "")
        src = UPLOADS.get(m.group(1)) if m else None
        if src:
            e = CODE.search(src)
            if MODE == "vuln" and e:
                return self._send(200, "NOCTIS%d" % (int(e.group(1)) * int(e.group(2))))
            if MODE == "echo":
                return self._send(200, src)
        self._send(200, "<html><body>Collaborative Passwords Manager</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
