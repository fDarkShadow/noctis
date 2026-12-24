#!/usr/bin/env python3
"""AspCMS commentList.asp id injection (CVE-2019-25765).

ASPCMS_MODE=vuln    : the filter strips "master" and the UNION row is rendered
ASPCMS_MODE=patched : id must be a number
ASPCMS_MODE=echo    : the requested address is reflected
"""
import os
import re
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ASPCMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")

    def do_GET(self):
        if MODE == "echo":
            self._send(200, "<html>%s %s</html>" % (self.path, unquote(self.path)))
            return
        if not self.path.startswith("/plug/comment/commentList.asp?id="):
            self._send(404, "Not found")
            return
        value = unquote(self.path.split("?id=", 1)[1]).replace("master", "")
        found = re.fullmatch(r"-1 union select top 1 UserID,GroupID,(\d+)\+(\d+),\1\+\2,now\(\),null,1 from \{prefix\}user", value)
        if MODE == "vuln" and found:
            self._send(200, "<li><b>%d</b></li>" % (int(found[1]) + int(found[2])))
        else:
            self._send(200, "<html>no comment</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
