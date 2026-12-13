#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# SCRIPT_MODE: vuln (traversal in files[] reads files), patched (parameter ignored), echo (every request returns passwd)
MODE = os.environ.get("SCRIPT_MODE", "patched")
DIR = os.environ.get("SCRIPT_DIR", "").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
TPL = DIR + "/plugins/system/cdscriptegrator/libraries/highslide/css/cssloader.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/css")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p.startswith(TPL):
            if MODE == "echo":
                return self._send(200, PASSWD)
            if MODE == "vuln" and "files[]=" in p:
                tail = p.split("files[]=", 1)[1].replace("%00.css", "")
                if tail.endswith("etc/passwd"):
                    return self._send(200, PASSWD)
                if tail.endswith("windows/win.ini"):
                    return self._send(200, WININI)
            return self._send(200, "/* no css */")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
