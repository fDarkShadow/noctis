#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# OSSIM_MODE: vuln (traversal in file reads the file), patched (file ignored), echo (every request returns passwd)
MODE = os.environ.get("OSSIM_MODE", "patched")
DIR = os.environ.get("OSSIM_DIR", "/ossim").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
TPL = DIR + "/repository/download.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p.startswith(TPL):
            if MODE == "echo":
                return self._send(200, PASSWD)
            if MODE == "vuln" and "file=" in p:
                f = p.split("file=", 1)[1].split("&", 1)[0]
                if f.endswith("etc/passwd"):
                    return self._send(200, PASSWD)
                return self._send(404, "No such file")
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
