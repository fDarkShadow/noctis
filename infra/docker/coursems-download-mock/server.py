#!/usr/bin/env python3
"""Course Registration Management System mock — download_file.php path traversal.

COURSEMS_MODE:
  vuln     path is joined to the download folder without filtering; the "../" steps reach /etc/passwd (a trailing
           NUL is cut like the original does)
  patched  path must be a bare file name: any traversal answers the plain page
  echo     honeypot returning a root line for any download_file.php request whose path ends in etc/passwd
COURSEMS_DIR  install folder, default "/coursems".
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("COURSEMS_MODE", "patched")
DIR = os.environ.get("COURSEMS_DIR", "/coursems")
BASE = "/var/www/coursems/files"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
FILES = {"/etc/passwd": PASSWD, "/var/www/coursems/files/syllabus.txt": "Syllabus"}
HOME = "<html><head><title>Course Downloads</title></head><body>Welcome</body></html>"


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
        if u.path != DIR + "/download_file.php":
            return self._send(404, "Not Found")
        path = unquote(parse_qs(u.query, keep_blank_values=True, encoding="latin-1").get("path", [""])[0], encoding="latin-1")
        path = path.split("\x00")[0]
        if MODE == "echo" and path.endswith("etc/passwd"):
            return self._send(200, HOME + "\n" + PASSWD)
        if MODE == "vuln" and path:
            key = posixpath.normpath(BASE + "/" + path)
            if key in FILES:
                return self._send(200, HOME + "\n" + FILES[key])
        self._send(200, HOME)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
