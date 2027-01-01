#!/usr/bin/env python3
"""EzGED3 data/showparaphdocs.php (CVE-2025-51539). Modes (EZGED_MODE): vuln (Linux, /ezged3), vuln_win (Windows, web
root, recognised by the /data/ listing), patched (session required), catchall (EzGED title, passwd for any request),
other (another product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("EZGED_MODE", "patched")
PREFIX = "" if MODE == "vuln_win" else "/ezged3"
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n"
TITLE = "<html><head><title>EzGED</title></head></html>"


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
        url = urlsplit(self.path)
        path = parse_qs(url.query).get("path", [""])[0]
        script = url.path == PREFIX + "/data/showparaphdocs.php"
        if MODE == "other":
            self._send(404, "Not found")
        elif MODE == "catchall":
            self._send(200, TITLE + "\n" + PASSWD)
        elif url.path == PREFIX + "/":
            self._send(200, "<html></html>" if MODE == "vuln_win" else TITLE)
        elif url.path == PREFIX + "/data/" and MODE == "vuln_win":
            self._send(200, '<a href="showparaphdocs.php">showparaphdocs.php</a>')
        elif script and MODE == "vuln":
            self._send(200, PASSWD if path.endswith("../etc/passwd") else "")
        elif script and MODE == "vuln_win":
            self._send(200, WININI if path.endswith("windows/win.ini") else "")
        elif script:
            self._send(401, "Requested authentication by session failed.")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
