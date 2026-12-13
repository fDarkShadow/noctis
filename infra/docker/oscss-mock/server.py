#!/usr/bin/env python3
# Mock for CVE-2011-4713 — osCSS2 <= 2.1.0 content.php _ID parameter directory traversal.
#
# OSCSS_MODE
#   vuln     : the _ID value is joined to the application folder without sanitising;
#              present files are returned raw, absent ones give an empty 200 page.
#   patched  : "../" in _ID is stripped (the shop page is shown, no file content).
#   blanket  : prints /etc/passwd for every content.php request.
#   honeypot : prints /etc/passwd for any _ID containing "etc/passwd" or "win.ini".
# OSCSS_OS
#   linux (default) : /etc/passwd exists.   windows : only /windows/win.ini exists.
# OSCSS_DIR
#   shop folder, default "" (web root); every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OSCSS_MODE", "patched")
OS = os.environ.get("OSCSS_OS", "linux")
DIR = os.environ.get("OSCSS_DIR", "")
SCRIPT = DIR + "/content.php"
APPROOT = "/var/www/html" + DIR

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/etc/passwd": PASSWD} if OS == "linux" else {"/windows/win.ini": WIN_INI}
SHOP = "<html><head><title>osCSS2 - Content</title></head><body>Content page</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        val = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "_ID":
                val = v
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if MODE == "honeypot":
            hit = "etc/passwd" in val or "win.ini" in val
            self._send(200, PASSWD if hit else SHOP)
            return
        if MODE != "vuln":
            self._send(200, SHOP)
            return
        path = posixpath.normpath(APPROOT + "/" + val.lstrip("/"))
        self._send(200, FILES.get(path, SHOP) if path in FILES else SHOP)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
