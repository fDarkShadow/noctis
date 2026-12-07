#!/usr/bin/env python3
"""SearchBlox mock — CVE-2013-3597 (CollectionListServlet getList credential disclosure).

SEARCHBLOX_MODE:
  vuln     search.html present and getList answers anonymously with the collection JSON.
  patched  search.html present, getList requires a login (401).
  blanket  not SearchBlox: every URL answers 200 with a page naming the markers as text.
  other    not SearchBlox: generic 200 page.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SEARCHBLOX_MODE", "patched")

PAGE = ('<html><head><title>SearchBlox</title></head><body>'
        '<form action="servlet/SearchServlet"><select id="searchPageCollectionList"></select></form>'
        '</body></html>\n')
LIST = ('{"colList":[{"colName":"web","rootURLStr1":"http://example.test/",'
        '"scanner-auth-user":"crawler","scanner-auth-password":"s3cret-mock",'
        '"scanner-user-agent":"SearchBlox"}]}')
TEXT = ('<html><body>servlet/SearchServlet searchPageCollectionList "scanner-auth-password" '
        'rootURLStr1</body></html>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html>It works</html>\n")
        if MODE == "blanket":
            return self._send(200, TEXT)
        if path == "/searchblox/search.html":
            return self._send(200, PAGE)
        if path == "/searchblox/servlet/CollectionListServlet":
            if MODE == "vuln":
                return self._send(200, LIST, "application/json")
            return self._send(401, "Unauthorized")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
