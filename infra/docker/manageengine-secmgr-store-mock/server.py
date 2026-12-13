#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# SECMGR_MODE: vuln (/store reads files), patched (/store rejects the traversal),
# echo (login page served, every other request returns passwd), nogate (store vulnerable but no login page)
MODE = os.environ.get("SECMGR_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
LOGIN = "<html><head><title>ZOHO Corp</title></head><body><div>>Security Manager Plus</</div></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/SecurityManager.cc" and MODE != "nogate":
            return self._send(200, LOGIN)
        if MODE == "echo":
            return self._send(200, PASSWD, "text/plain")
        if p.startswith("/store?f="):
            if MODE in ("vuln", "nogate"):
                f = p.split("f=", 1)[1].replace("..%2f", "")
                if f == "etc/passwd":
                    return self._send(200, PASSWD, "text/plain")
                if f == "windows/win.ini":
                    return self._send(200, WININI, "text/plain")
            return self._send(404, "file not found")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
