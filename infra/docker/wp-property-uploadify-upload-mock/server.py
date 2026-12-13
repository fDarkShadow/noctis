#!/usr/bin/env python3
"""WordPress WP-Property uploadify.php upload mock. Nothing is written to disk or executed: uploads are kept
in memory under their file name and their PHP is emulated by matching `print "NOCTIS".(A*B); die;`.

WPPROP_MODE:
  vuln     /wp-content/plugins/wp-property/third-party/uploadify/uploadify.php stores the upload; the file served from
           /wp-content/plugins/wp-property/third-party/uploadify/ prints NOCTIS<A*B>
  patched  uploadify.php refuses the upload (403)
  echo     honeypot: stores uploads and serves their raw source (never evaluates it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPPROP_MODE", "patched")
UPLOADS = {}
CODE = re.compile(r'<\?php print "NOCTIS"\.\((\d+)\*(\d+)\); die; \?>')
UP = "/wp-content/plugins/wp-property/third-party/uploadify/uploadify.php"
TMP = "/wp-content/plugins/wp-property/third-party/uploadify/"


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
        m = re.search(r'name="Filedata"; filename="([^"]+)";\r\nContent-Type: application/octet-stream\r\n\r\n(.*?)\r\n--', data, re.S)
        folder = re.search(r'name="folder"\r\n\r\n(.*?)\r\n--', data, re.S)
        if m and folder and folder.group(1) == TMP:
            UPLOADS[m.group(1)] = m.group(2)
        self._send(200, "1")

    def do_GET(self):
        if not self.path.startswith(TMP):
            return self._send(404, "Not found")
        src = UPLOADS.get(self.path[len(TMP):])
        if src:
            e = CODE.search(src)
            if MODE == "vuln" and e:
                return self._send(200, "NOCTIS%d" % (int(e.group(1)) * int(e.group(2))))
            if MODE == "echo":
                return self._send(200, src)
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
