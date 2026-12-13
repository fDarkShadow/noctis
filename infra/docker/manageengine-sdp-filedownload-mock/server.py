#!/usr/bin/env python3
"""ManageEngine ServiceDesk Plus mock — workorder/FileDownload.jsp fName path traversal.

fName is URL-decoded, cut at the first NUL byte and joined to the support attachments
directory; a name made only of "../" climbs out of it. Vuln: etc/passwd and
windows/win.ini under that traversal return their content, any other file answers
an empty 200. Patched: fName with ".." is refused. acceptall (SDP_MODE): honeypot that
returns a passwd file for every request.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SDP_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"
FILES = {"etc/passwd": PASSWD, "windows/win.ini": WININI}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        sp = urlsplit(self.path)
        if sp.path != "/workorder/FileDownload.jsp":
            self._send(404, "Not found")
            return
        raw = ""
        for part in sp.query.split("&"):
            if part.startswith("fName="):
                raw = part[len("fName="):]
        name = unquote(raw).split("\x00")[0]
        if MODE == "acceptall":
            self._send(200, PASSWD)
            return
        if ".." in name.split("/"):
            if MODE == "patched":
                self._send(200, "<html><body>Invalid file name</body></html>", "text/html")
                return
            target = posixpath.normpath("/" + name).lstrip("/")
            self._send(200, FILES.get(target, ""))
            return
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
