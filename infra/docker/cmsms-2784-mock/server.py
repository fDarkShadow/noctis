#!/usr/bin/env python3
"""CMS Made Simple Host header reflection mock (CVE-2016-2784).

CMSMS2784_MODE:
  vuln     index.php builds <base href='http://HOST/'> from the Host header, unencoded
  patched  the Host value is HTML-encoded
CMSMS2784_DIR  optional install sub-directory (e.g. /cmsms)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("CMSMS2784_MODE", "patched") == "vuln"
DIR = os.environ.get("CMSMS2784_DIR", "")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        if urlsplit(self.path).path == DIR + "/index.php":
            host = self.headers.get("Host", "")
            if not VULN:
                host = html.escape(host)
            self._send(200, "<html><head><base href='http://%s/' /><title>Home</title></head>"
                            "<body><a href=\"http://www.cmsmadesimple.org\">CMS Made Simple</a> - "
                            "<a>CMSMS Works</a></body></html>" % host)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
