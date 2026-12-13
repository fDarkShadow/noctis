#!/usr/bin/env python3
"""Mock for the PHP Webcam Video Conference rtmp_login.php s local file inclusion.

VC_MODE
  vuln    : /vc/rtmp_login.php reads the file named by s.
  patched : the parameter is ignored.
  blanket : the passwd content for every request.
"""
import os
import posixpath
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VC_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
}
PAGE = "<html><head><title>Video Conference by VideoWhisper.com</title></head><body>ok</body></html>"
ROOT = "/var/www/vc/"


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

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "blanket" and path != "/vc/index.php":
            self._send(200, FILES["/etc/passwd"])
            return
        if path == "/vc/index.php":
            self._send(200, PAGE)
            return
        if path != "/vc/rtmp_login.php":
            self._send(404, "not found")
            return
        page = parse_qs(query).get("s", [None])[0]
        if MODE == "vuln" and page:
            target = posixpath.normpath(ROOT + page)
            if target in FILES:
                self._send(200, PAGE + FILES[target])
                return
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
