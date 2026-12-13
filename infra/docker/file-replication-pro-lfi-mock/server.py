#!/usr/bin/env python3
# Mock for File Replication Pro <= 7.2.0 DetailedLogReader.jsp?log_path=<traversal> directory traversal.
#
# FRP_MODE
#   vuln     : the file named by log_path is printed (path normalised from the filesystem root).
#   patched  : log_path outside the log directory is refused.
#   blanket  : prints /etc/passwd and win.ini on every request (the absent-file control must stop it).
#   honeypot : prints a fake /etc/passwd for any log_path ending in etc/passwd.
# FRP_OS   linux (default): /etc/passwd exists; windows: only /windows/win.ini.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FRP_MODE", "patched")
OS = os.environ.get("FRP_OS", "linux")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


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
        u = urlsplit(self.path)
        if u.path != "/DetailedLogReader.jsp":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lp = parse_qs(u.query).get("log_path", [""])[0]
        if MODE == "blanket":
            self._send(200, "<pre>%s</pre>" % (PASSWD + WIN_INI))
        elif MODE == "honeypot":
            self._send(200, "<pre>%s</pre>" % (PASSWD if lp.endswith("etc/passwd") else ""))
        elif MODE == "vuln":
            self._send(200, "<pre>%s</pre>" % FILES.get(posixpath.normpath("/" + lp.lstrip("./")), ""))
        else:
            self._send(200, "<pre>log not found</pre>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
