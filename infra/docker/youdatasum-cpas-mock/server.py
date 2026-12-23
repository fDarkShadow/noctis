#!/usr/bin/env python3
"""CPAS downPlugs (CVE-2024-58396). CPAS_MODE: vuln, windows (vulnerable on Windows), patched
(traversal refused) or everywhere (a server answering every download with passwd),
winall (every download is win.ini) or page (passwd printed by a page that is not a download)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CPAS_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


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
        if url.path != "/cpasm4/plugInManController/downPlugs":
            return self._send(404, "Not found")
        target = parse_qs(url.query).get("fileId", [""])[0]
        content = None
        if MODE == "page":
            return self._send(200, PASSWD)
        if MODE == "winall":
            content = WININI
        elif MODE == "everywhere":
            content = PASSWD
        elif MODE == "vuln" and target.endswith("../etc/passwd"):
            content = PASSWD
        elif MODE == "windows" and target.endswith("../windows/win.ini"):
            content = WININI
        if content is None:
            return self._send(404, "File not found")
        self._send(200, content, "multipart/form-data", [("Content-Disposition", "attachment;fileName=noctis.txt")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
