#!/usr/bin/env python3
"""TinyWebGallery 1.8.3 admin/index.php mock. TWG_MODE: vuln | patched (dir encoded, item ignored).
TWG_ONLY=xss|lfi: only that weakness is present. TWG_ECHO=1: every path under the folder echoes the query raw and
prints a passwd line (the absent-page / absent-file controls suppress it). TWG_OTHER=1: home page is not TinyWebGallery.
TWG_DIR: install folder (default /twg)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

VULN = os.environ.get("TWG_MODE", "patched") == "vuln"
ONLY = os.environ.get("TWG_ONLY", "")
ECHO = os.environ.get("TWG_ECHO", "") == "1"
OTHER = os.environ.get("TWG_OTHER", "") == "1"
DIR = os.environ.get("TWG_DIR", "/twg")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
HOME = "<html><body><h1>Gallery</h1><p>Photo Gallery powered by TinyWebGallery 1.8.3</p></body></html>"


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
        u = urlsplit(self.path)
        if u.path == DIR + "/index.php":
            return self._send(200, "<html>Shop</html>" if OTHER else HOME)
        if ECHO and u.path.startswith(DIR + "/"):
            return self._send(200, "<html>" + unquote(u.query) + PASSWD + "</html>")
        if u.path != DIR + "/admin/index.php":
            return self._send(404, "Not found")
        qs = parse_qs(u.query, keep_blank_values=True)
        out = "<html><body><h2>Admin</h2>"
        if "dir" in qs:
            d = qs["dir"][0]
            out += "<p>Folder: %s</p>" % (d if (VULN and ONLY != "lfi") else html.escape(d))
        if qs.get("action") == ["edit"] and VULN and ONLY != "xss":
            item = qs.get("item", [""])[0]
            if item.endswith("/etc/passwd"):
                out += "<pre>" + PASSWD + "</pre>"
            elif item.endswith("windows/win.ini"):
                out += "<pre>" + WININI + "</pre>"
        self._send(200, out + "</body></html>")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
