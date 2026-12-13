#!/usr/bin/env python3
"""WordPress Complete Gallery Manager upload-images.php upload mock. Nothing is written to disk or executed:
uploads are kept in memory under their stored path and their PHP is emulated by matching
`print "NOCTIS".(A*B); die;`.

CGM_MODE:
  vuln     frames/upload-images.php stores the upload and answers {"success":true,"url":...}; the stored file
           prints NOCTIS<A*B>
  patched  upload-images.php refuses the upload (403)
  echo     honeypot: stores uploads and serves their raw source (never evaluates it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CGM_MODE", "patched")
UPLOADS = {}
CODE = re.compile(r'<\?php print "NOCTIS"\.\((\d+)\*(\d+)\); die; \?>')
UP = "/wp-content/plugins/complete-gallery-manager/frames/upload-images.php"
STORE = "/wp-content/uploads/complete-gallery/"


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
        if MODE == "patched":
            return self._send(403, "Forbidden")
        m = re.search(r'name="qqfile"; filename="([^"]+)"\r\nContent-Type: application/octet-stream\r\n\r\n(.*?)\r\n\r\n--', data, re.S)
        if not m:
            return self._send(200, '{"success":false}')
        UPLOADS[STORE + m.group(1)] = m.group(2)
        url = "http:\\/\\/127.0.0.1" + (STORE + m.group(1)).replace("/", "\\/")
        self._send(200, '{"success":true,"url":"%s"}' % url)

    def do_GET(self):
        src = UPLOADS.get(self.path)
        if src is None:
            return self._send(404, "Not found")
        e = CODE.search(src)
        if MODE == "vuln" and e:
            return self._send(200, "NOCTIS%d" % (int(e.group(1)) * int(e.group(2))))
        self._send(200, src if MODE == "echo" else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
