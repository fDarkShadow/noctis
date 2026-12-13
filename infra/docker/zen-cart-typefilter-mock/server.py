#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# ZENCART_MODE: vuln (typefilter traversal reads the file), patched (parameter ignored), echo (every request returns passwd)
MODE = os.environ.get("ZENCART_MODE", "patched")
DIR = os.environ.get("ZENCART_DIR", "").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p.startswith(DIR + "/index.php"):
            if MODE == "echo":
                return self._send(200, PASSWD)
            if MODE == "vuln" and "typefilter=" in p:
                t = p.split("typefilter=", 1)[1].replace("%00", "")
                if t.endswith("etc/passwd"):
                    return self._send(200, PASSWD)
                if t.endswith("windows/win.ini"):
                    return self._send(200, WININI)
            return self._send(200, "<html><body>Zen Cart</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
