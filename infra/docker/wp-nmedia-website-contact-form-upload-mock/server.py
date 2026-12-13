#!/usr/bin/env python3
"""WordPress N-Media Website Contact Form upload mock. Nothing is written to disk or executed: uploads are
kept in memory under their stored path and their PHP is emulated by matching
`print "NOCTIS".(A*B); ... unlink($f); die;` (the file is dropped after its first run, like the real one).

NMEDIA_CF_MODE:
  vuln     admin-ajax.php (action nm_webcontact_upload_file) stores the upload and answers
           {"status":"uploaded","filename":"<n>-<name>"}; the stored file prints NOCTIS<A*B>
  patched  admin-ajax.php answers 0 (no such action for guests)
  echo     honeypot: stores uploads and serves their raw source (never evaluates it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NMEDIA_CF_MODE", "patched")
UPLOADS = {}
CODE = re.compile(r'<\?php print "NOCTIS"\.\((\d+)\*(\d+)\);.*?die; \?>', re.S)
UP = "/wp-admin/admin-ajax.php"
STORE = "/wp-content/uploads/contact_files/"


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
        if self.path != UP:
            return self._send(404, "Not found")
        if MODE == "patched" or "nm_webcontact_upload_file" not in data:
            return self._send(200, "0")
        m = re.search(r'name="Filedata"; filename="([^"]+)"\r\nContent-Type: application/octet-stream\r\n\r\n(.*?)\r\n\r\n--', data, re.S)
        if not m:
            return self._send(200, '{"status":"error"}')
        stored = "1428000000-" + m.group(1)
        UPLOADS[STORE + stored] = m.group(2)
        self._send(200, '{"status":"uploaded","filename":"%s"}' % stored)

    def do_GET(self):
        src = UPLOADS.get(self.path)
        if src is None:
            return self._send(404, "Not found")
        e = CODE.search(src)
        if MODE == "vuln" and e:
            UPLOADS.pop(self.path, None)
            return self._send(200, "NOCTIS%d" % (int(e.group(1)) * int(e.group(2))))
        self._send(200, src if MODE == "echo" else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
