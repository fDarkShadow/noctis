#!/usr/bin/env python3
"""Application reading a zip entry with TbsZip (CVE-2025-65465).

GET /            page linking to the download script
GET /get.php     file= is the entry name

TBSZIP_MODE
  vuln     TbsZip 2.17: the name is printed unencoded in the error message
  patched  TbsZip 2.18: the name is HTML-encoded
  echo     no TbsZip: the name is echoed unencoded in another message
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TBSZIP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, '<html><body><a href="/get.php?zip=docs.zip&amp;file=readme.txt">readme</a><form action="/admin.php"><input type="hidden" name="action" value="delete"><input name="id" value="5"><input type="submit"></form></body></html>')
        if url.path == "/admin.php" and "noctis" in url.query:
            # Replaying a state-changing form must not happen: a finding here would show on a patched host.
            return self._send(200, '<strong>clsTbsZip ERROR with the zip archive:</strong> File "'
                              + unquote(url.query) + '"')
        if url.path != "/get.php":
            return self._send(404, "Not found")
        name = (parse_qs(url.query).get("file") or [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>File " + name + " is not available.</body></html>")
        if MODE != "vuln":
            name = html.escape(name)
        self._send(200, '<strong>clsTbsZip ERROR with the zip archive:</strong> File "' + name
                        + '" is not found in the Central Directory.<br>\r\n')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
