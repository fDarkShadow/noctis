#!/usr/bin/env python3
import os
import re
from hashlib import md5
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit, unquote_plus
from mocklib import serve

MODE = os.environ.get("IDOCVIEW_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/":
            title = "Another viewer" if MODE == "other" else "I Doc View"
            return self._send(200, "<html><title>%s</title></html>" % title)
        if url.path == "/doc/upload":
            if MODE == "patched" or query.get("token") != ["testtoken"]:
                return self._send(200, '{"code":0,"desc":"invalid token"}', "application/json")
            name = query.get("url", [""])[0]
            if MODE != "catchall" and name != "file:///etc/passwd":
                return self._send(200, '{"code":0,"desc":"file not found"}', "application/json")
            return self._send(200, '{"code":1,"ext":"txt","success":true,"srcUrl":"\\/data\\/doc\\/a1.txt"}', "application/json")
        if url.path == "/data/doc/a1.txt" and MODE != "patched":
            return self._send(200, PASSWD, "text/plain")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
