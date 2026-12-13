#!/usr/bin/env python3
"""Joomla! weblinks-categories id SQL error page mock (no CVE).

WEBLINKS_MODE
  vuln     id=/ prints the Joomla! error page with the failed SELECT
  patched  id is validated, no error page
  blanket  honeypot: every request prints the error page
WEBLINKS_DIR  install folder, default "" (web root); other paths answer 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBLINKS_MODE", "patched")
DIR = os.environ.get("WEBLINKS_DIR", "").rstrip("/")
ERROR = ("<html><body><h1>Error</h1><p>An error has occurred while processing your request. Please report "
         "the error below to the site administrator.</p><pre>SQL=SELECT a.id, a.title FROM jos_tags AS a "
         "WHERE a.tag_id IN (/)</pre></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/index.php/weblinks-categories":
            return self._send(404, "Not found")
        ident = parse_qs(u.query, keep_blank_values=True).get("id", [""])[0]
        if MODE == "blanket" or (MODE == "vuln" and not ident.isdigit()):
            return self._send(200, ERROR)
        self._send(200, "<html><body><h1>Web Links</h1><p>No categories</p></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
