#!/usr/bin/env python3
"""gpt-crawler POST /crawl. GPT_CRAWLER_MODE: vuln | patched (output path refused by the schema).
GPT_CRAWLER_VARIANT: "" | auth (401) | other (another application)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN = os.environ.get("GPT_CRAWLER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("GPT_CRAWLER_VARIANT", "")

MISSING = ('{"code":"invalid_type","expected":"string","received":"undefined","path":["url"],"message":"Required"},'
           '{"code":"invalid_type","expected":"number","received":"undefined","path":["maxPagesToCrawl"],"message":"Required"}')
PATH = ',{"code":"custom","path":["outputFileName"],"message":"Invalid file name"}'

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        self._send(404, "Cannot GET", "text/html")

    def do_POST(self):
        self._body()
        if urlsplit(self.path).path != "/crawl" or VARIANT == "other":
            return self._send(404, "Cannot POST", "text/html")
        if VARIANT == "auth":
            return self._send(401, '{"message":"Unauthorized"}')
        issues = MISSING if VULN else MISSING + PATH
        self._send(500, '{"message":"Error occurred during crawling","error":{"issues":[%s],"name":"ZodError"}}' % issues)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
