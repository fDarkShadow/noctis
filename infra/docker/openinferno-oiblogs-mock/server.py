#!/usr/bin/env python3
"""OpenInferno OI.Blogs loadScripts.php local file inclusion mock.

OIBLOG_MODE: vuln (traversal in scripts reads files), patched (parameter ignored), echo (every request returns passwd),
             nobanner (vulnerable script but no "Powered By" footer)
OIBLOG_DIR: directory the blog is served under (default "")
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("OIBLOG_MODE", "patched")
DIR = os.environ.get("OIBLOG_DIR", "").rstrip("/")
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
            foot = "" if MODE == "nobanner" else "<p>Powered By OI.Blogs</p>"
            return self._send(200, "<html><body>Blog home %s</body></html>" % foot)
        if u.path == DIR + "/sources/javascript/loadScripts.php":
            if MODE == "echo":
                return self._send(200, PASSWD, "text/javascript")
            if MODE in ("vuln", "nobanner") and "scripts=" in u.query:
                tail = u.query.split("scripts=", 1)[1].replace("%00", "")
                if tail.endswith("etc/passwd"):
                    return self._send(200, PASSWD, "text/javascript")
                if tail.endswith("windows/win.ini"):
                    return self._send(200, WININI, "text/javascript")
            return self._send(200, "/* none */", "text/javascript")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
