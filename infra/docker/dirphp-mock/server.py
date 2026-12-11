#!/usr/bin/env python3
# Mock for CVE-2014-5115 — DirPHP index.php phpfile file read.
#
# DIRPHP_MODE
#   vuln     : index.php?phpfile=<path> returns the file named by the (absolute) path.
#   patched  : phpfile is ignored, the normal listing page is returned.
#   blanket  : prints /etc/passwd for every request of index.php — the absent-file control must keep it from being reported.
#   honeypot : fake /etc/passwd for any phpfile ENDING in etc/passwd — the control path ends with the same file.
# DIRPHP_OS : linux (default) | windows (only /windows/win.ini exists)
# DIRPHP_DIR: folder of the script, default "/phpdir"; other paths answer 404.
# DIRPHP_NOPAGE=1 : the page lacks the DirPHP markers (gate must stop the feed).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DIRPHP_MODE", "patched")
OS = os.environ.get("DIRPHP_OS", "linux")
DIR = os.environ.get("DIRPHP_DIR", "/phpdir")
NOPAGE = os.environ.get("DIRPHP_NOPAGE") == "1"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}

PAGE = (
    "<html><head><title>DirPHP</title></head><body><h1>Index of /</h1>"
    "<table><tr><td>readme.txt</td></tr></table>"
    "<p>Powered by <a href='#'>DirPHP</a> v1.0 - Created &amp; Maintained by Stuart Montgomery<</p></body></html>"
).replace("&amp;", "&")
PAGE_PLAIN = "<html><body><h1>Index of /</h1></body></html>"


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
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        phpfile = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "phpfile":
                phpfile = v
        page = PAGE_PLAIN if NOPAGE else PAGE
        if MODE == "blanket":
            self._send(200, page + PASSWD)
        elif MODE == "honeypot" and phpfile is not None and phpfile.endswith("etc/passwd"):
            self._send(200, PASSWD)
        elif MODE in ("vuln", "honeypot") and phpfile is not None:
            content = FILES.get(posixpath.normpath(phpfile))
            self._send(200, page + (content or ""))
        else:
            self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
