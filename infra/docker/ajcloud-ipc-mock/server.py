#!/usr/bin/env python3
"""AJCloud IPC camera jdbhttpd web server, CVE-2026-56718.

AJC_MODE     vuln | patched
AJC_VARIANT  "" | catchall (every path returns a passwd file) | other (same flaw shape, another server)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("AJC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AJC_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n"
NOT_FOUND = "<HTML><TITLE>Not Found</TITLE>\r\n<BODY><P>The server could not fulfill the request.</BODY></HTML>\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "lighttpd/1.4.59" if VARIANT == "other" else "jdbhttpd/0.1.0"

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        # self.requestline keeps the path exactly as sent (../ segments included)
        path = self.requestline.split(" ")[1]
        traversal = path.startswith("/../") and path.endswith("/etc/passwd")
        if VARIANT == "catchall" or (VULN and traversal):
            self._send(200, PASSWD, "text/plain")
        else:
            self._send(404, NOT_FOUND, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
