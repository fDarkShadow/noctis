#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# SANDBOX_MODE: vuln (traversal reads files), patched (parameter ignored), echo (every request returns passwd),
# nogate (no Sandbox banner on index.php)
MODE = os.environ.get("SANDBOX_MODE", "patched")
DIR = os.environ.get("SANDBOX_DIR", "").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
TPL = DIR + "/admin.php"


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
        if p == DIR + "/index.php":
            return self._send(200, "<html>login</html>" if MODE == "nogate" else
                              "<html><div>Powered by Sandbox</div></html>")
        if p.startswith(TPL):
            if MODE == "echo":
                return self._send(200, PASSWD)
            if MODE == "vuln" and "a=" in p:
                tail = p.split("a=", 1)[1].replace("%00", "")
                if tail.endswith("etc/passwd"):
                    return self._send(200, PASSWD)
                if tail.endswith("windows/win.ini"):
                    return self._send(200, WININI)
            return self._send(200, "<html>Warning: include failed</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
