#!/usr/bin/env python3
"""Cuppa CMS beta 0.1 mock: alerts/alertConfigField.php includes $_GET['urlConfig'].

CUPPA_MODE:
  vuln      the urlConfig file is returned (relative ../ path resolved from the script folder)
  patched   urlConfig is ignored (empty reply)
  blanket   tarpit: /etc/passwd on every request to the plugin script
  honeypot  fake /etc/passwd for any urlConfig ENDING in etc/passwd
CUPPA_DIR   CMS folder, default "" (web root)
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl
from mocklib import serve

MODE = os.environ.get("CUPPA_MODE", "patched")
DIR = os.environ.get("CUPPA_DIR", "")
SCRIPT = DIR + "/alerts/alertConfigField.php"
INDEX = DIR + "/index.php"
LOGIN = "<html><head><title>Cuppa CMS</title></head><body><form>Username<input name=u>Password<input name=p></form></body></html>"
PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
          "www-data:x:33:33:www-data:/var/www:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/etc/passwd": PASSWD, "/windows/win.ini": WIN_INI}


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
        path, _, query = self.path.partition("?")
        if path == INDEX:
            self._send(200, LOGIN)
            return
        if path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        req = ""
        for k, v in parse_qsl(query, keep_blank_values=True):
            if k == "urlConfig":
                req = v
        if MODE == "blanket":
            self._send(200, PASSWD)
        elif MODE == "honeypot":
            self._send(200, PASSWD if req.endswith("etc/passwd") else "")
        elif MODE == "vuln":
            self._send(200, FILES.get(posixpath.normpath("/" + req.replace("../", "").lstrip("/")), ""))
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
