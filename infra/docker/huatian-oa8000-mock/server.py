#!/usr/bin/env python3
"""Huatian OA8000 ntkodownload.jsp (CVE-2024-58406). OA_MODE: vuln, nowinini (only web.xml is
readable), patched everywhere (every filename returns win.ini) or
xmlall (every filename returns web.xml)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OA_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
WEBXML = '<?xml version="1.0" encoding="UTF-8"?>\n<web-app version="3.0">\n</web-app>\n'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/OAapp/jsp/trace/ntkodownload.jsp":
            return self._send(404, "Not found")
        target = parse_qs(url.query).get("filename", [""])[0]
        content = None
        if MODE == "everywhere":
            content = WININI
        elif MODE == "xmlall":
            content = WEBXML
        elif MODE == "vuln" and target.endswith("../windows/win.ini"):
            content = WININI
        elif MODE in ("vuln", "nowinini") and target.endswith("../htoa/Tomcat/webapps/ROOT/WEB-INF/web.xml"):
            content = WEBXML
        if content is None:
            return self._send(200, "")
        self._send(200, content, "application/octet-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
