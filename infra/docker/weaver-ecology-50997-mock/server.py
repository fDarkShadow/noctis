#!/usr/bin/env python3
import json
import os
import re
import time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve
import hashlib

# MODE: vuln | patched (id is cast to an integer) | echo (reflects the request) | other
MODE = os.environ.get("ECOLOGY_MODE", "patched")

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode("latin-1")


class Handler(Base):
    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        if MODE == "other" or url.path != "/pweb/careerapply/HrmCareerApplyPerView.jsp":
            return self._send(404, "Not found")
        value = parse_qs(url.query).get("id", [""])[0]
        m = re.search(r"HashBytes\('MD5','([A-Za-z0-9]+)'\)", value)
        row = ""
        if MODE == "vuln" and m and re.match(r"-1 union select ", value):
            row = "<tr><td>0x%s</td><td>ecology</td></tr>" % hashlib.md5(m.group(1).encode()).hexdigest()
        self._send(200, "<html><body><table>%s</table></body></html>" % row)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
