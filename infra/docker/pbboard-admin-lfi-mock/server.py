#!/usr/bin/env python3
"""PBBoard admin.php page parameter local file inclusion mock.

PBB_MODE: vuln (traversal in page reads files), patched (parameter ignored), echo (every request returns passwd),
             nobanner (vulnerable script but no "Powered By" footer)
PBB_DIR: directory the blog is served under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("PBB_MODE", "patched")
DIR = os.environ.get("PBB_DIR", "").rstrip("/")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == DIR + "/index.php":
            foot = "" if MODE == "nobanner" else "<p>Powered By PBBoard</p>"
            return self._send(200, "<html><body>Blog home %s</body></html>" % foot)
        if u.path == DIR + "/admin.php":
            if MODE == "echo":
                return self._send(200, PASSWD, "text/html")
            if MODE in ("vuln", "nobanner") and "page=" in u.query:
                tail = u.query.split("page=", 1)[1].replace("%00", "")
                if tail.endswith("etc/passwd"):
                    return self._send(200, PASSWD, "text/html")
                if tail.endswith("windows/win.ini"):
                    return self._send(200, WININI, "text/html")
            return self._send(200, "/* none */", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
