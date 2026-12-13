#!/usr/bin/env python3
"""WordPress Import CSV upload-process.php fichier traversal mock (no CVE).

POST <dir>/wp-content/plugins/xml-and-csv-import-in-article-content/upload-process.php   (dir: "", /wordpress, /blog)
     multipart/form-data: type=url, fichier=../../../<file>

WPCSV_MODE
  vuln     /etc/passwd, boot.ini and windows/win.ini are printed, other files give an empty 200
  patched  the fichier value is ignored: empty 200
  blanket  honeypot: every request prints the files
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPCSV_MODE", "patched")
SCRIPT = "/wp-content/plugins/xml-and-csv-import-in-article-content/upload-process.php"
FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n",
    "boot.ini": "[boot loader]\ntimeout=30\n",
    "windows/win.ini": "; for 16-bit app support\n[fonts]\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode("latin-1")
        path = self.path.split("?")[0]
        for b in ("/wordpress", "/blog"):
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path != SCRIPT:
            return self._send(404, "Not found")
        m = re.search(r'name="fichier"\r\n\r\n(.*?)\r\n--', data, re.S)
        name = m.group(1) if m else ""
        out = ""
        if MODE == "blanket":
            out = "".join(FILES.values())
        elif MODE == "vuln" and name.startswith("../"):
            out = FILES.get(name.lstrip("./"), "")
        self._send(200, "<html>" + out + "</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
