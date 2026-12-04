#!/usr/bin/env python3
"""Microsoft IIS 5.0 mock — .ida ISAPI mapping (CVE-2001-0500 / MS01-033).

vuln:    .ida mapped to idq.dll — a request for a missing .ida file gets the
         Indexing Service error quoting the physical path of that file.
patched: .ida unmapped — the plain IIS 404 page, which (like many 404 pages)
         reflects the requested path, to prove the feed does not fire on a
         mere path reflection.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve  # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("IIS_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/5.0"
    sys_version = ""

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
        path = unquote(self.path.split("?", 1)[0])
        name = path.rsplit("/", 1)[-1]
        if VULN_MODE and name.lower().endswith(".ida"):
            self._send(200, "<HTML>The IDQ file c:\\inetpub\\wwwroot\\%s could not be found.\r\n" % name)
        elif path == "/":
            self._send(200, "<html><head><title>Under Construction</title></head><body>IIS</body></html>")
        else:
            self._send(404, "<html><head><title>The page cannot be found</title></head>"
                            "<body><h1>The page cannot be found</h1><p>%s</p>"
                            "<p>HTTP 404 - File not found<br>Internet Information Services</p></body></html>" % path)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
