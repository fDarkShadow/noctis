#!/usr/bin/env python3
"""WordPress Method theme dl-skin.php arbitrary file download mock (no CVE).

WPM_MODE
  vuln     POST /lib/scripts/dl-skin.php returns /etc/passwd or windows/win.ini content for _mysite_download_skin
  patched  the script only serves files below the skin folder (404 for anything else)
  catchall every POST answers 200 with the same page, whatever the path (the control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("WPM_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n",
}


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
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if MODE == "catchall":
            self._send(200, "<html><body>Welcome</body></html>")
        elif self.path.split("?")[0] == "/lib/scripts/dl-skin.php":
            f = form.get("_mysite_download_skin", [""])[0]
            if MODE == "vuln" and f in FILES:
                self._send(200, FILES[f])
            elif MODE == "vuln":
                self._send(404, "File not found")
            else:
                self._send(403, "Forbidden")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
