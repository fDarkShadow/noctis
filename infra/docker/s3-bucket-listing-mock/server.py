#!/usr/bin/env python3
"""S3-compatible bucket listing mock (no CVE).

GET /  ->  application/xml <ListBucketResult> listing

S3PL_MODE
  vuln     the root path lists the bucket (public ListBucket)
  patched  the root path answers AccessDenied (403)
  echo     honeypot: every path returns the listing (control request suppresses it)
  html     200 text/html page that mentions ListBucketResult (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("S3PL_MODE", "patched")
LISTING = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    "<Name>noctis-bucket</Name><Prefix></Prefix><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>"
    "<Contents><Key>index.html</Key><Size>10</Size></Contents></ListBucketResult>"
)
DENIED = '<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>'
NOKEY = '<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, LISTING)
        if MODE == "html":
            return self._send(200, "<html><body>&lt;ListBucketResult&gt;\n<ListBucketResult></body></html>", "text/html")
        if path != "/":
            return self._send(404, NOKEY)
        if MODE == "vuln":
            return self._send(200, LISTING)
        self._send(403, DENIED)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
