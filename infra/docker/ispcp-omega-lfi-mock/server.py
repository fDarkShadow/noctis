#!/usr/bin/env python3
"""ispCP Omega mock — bundled net2ftp skin directory file inclusion.

ISPCP_MODE:
  vuln     application_skinsdir is joined to the skins folder without filtering; the "../" steps reach /etc/passwd (a trailing
           NUL is cut like the original does)
  patched  the skin directory must be a known skin: any traversal answers the plain ispCP page
  echo     honeypot returning a root line for any index.php request whose skin directory ends in etc/passwd
ISPCP_DIR  install folder, default "/ispcp".
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ISPCP_MODE", "patched")
DIR = os.environ.get("ISPCP_DIR", "/ispcp")
BASE = "/var/www/ispcp/gui/tools/filemanager/skins"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
FILES = {"/etc/passwd": PASSWD, "/var/www/ispcp/gui/tools/filemanager/skins/mobile/admin1.template.php": "<?php // en ?>"}
HOME = "<html><head><title>ispCP Omega</title></head><body>Welcome<div>Powered by <a href=\"http://isp-control.net\">ispCP Omega</a></div></body></html>"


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
        sink = DIR + "/tools/filemanager/skins/mobile/admin1.template.php"
        if u.path not in (DIR + "/index.php", sink):
            return self._send(404, "Not Found")
        if u.path == DIR + "/index.php":
            return self._send(200, HOME)
        lang = unquote(parse_qs(u.query, keep_blank_values=True, encoding="latin-1").get("net2ftp_globals[application_skinsdir]", [""])[0], encoding="latin-1")
        lang = lang.split("\x00")[0]
        if MODE == "echo" and lang.endswith("etc/passwd"):
            return self._send(200, HOME + "\n" + PASSWD)
        if MODE == "vuln" and lang:
            key = posixpath.normpath(BASE + "/" + lang)
            if key in FILES:
                return self._send(200, HOME + "\n" + FILES[key])
        self._send(200, HOME)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
