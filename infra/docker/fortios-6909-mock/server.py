#!/usr/bin/env python3
# FortiGate web administration interface root page (CVE-2016-6909 mock).
# FortiOS answers "/" with a small redirect page whose ETag is
# "<inode>_<size>_<mtime>" in hex; the mtime identifies the firmware build.
# vuln: mtime of a build listed as exploitable (FortiGate-200A build 0483,
# the exact header from the public operator notes).
# patched: mtime of a later, fixed build. FGT_ETAG overrides the header.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("FORTIOS_MODE", "patched") == "vuln"
ETAG = os.environ.get("FGT_ETAG") or ('"728_4f_468ac251"' if VULN_MODE else '"728_4f_50a3b2c1"')

ROOT = (
    b'<html><head><script language="JavaScript">top.location="/login";'
    b"</script></head><body></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, ROOT, extra={
                "Last-Modified": "Tue, 03 Jul 2007 21:40:33 GMT",
                "ETag": ETAG,
                "Accept-Ranges": "bytes",
            })
        else:
            self._send(404, "Not found")

    def do_HEAD(self): self.do_GET()
    def do_POST(self): self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
