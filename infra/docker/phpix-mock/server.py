#!/usr/bin/env python3
"""PHPix Album traversal mock — CVE-2000-0919.

PHPIX_MODE:
  vuln      Album/ lists the directory named by the album parameter, ../ allowed
  patched   album parameter confined to the photo root (default)
  catchall  every URL answers 200 with the /etc listing page
  error     traversal answers 500 quoting the names, other albums 404
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PHPIX_MODE", "patched")
LISTING = ("<HTML><BODY><H1>Album: etc</H1>"
           "<A HREF=\"?start=0\">Prev 20</A> <A HREF=\"?start=20\">Next 20</A><BR>"
           "<UL><LI>group</LI><LI>hosts</LI><LI>passwd</LI><LI>shadow</LI></UL></BODY></HTML>")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.12"
    sys_version = ""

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
        album = parse_qs(u.query).get("album", [""])[0]
        if MODE == "catchall":
            self._send(200, LISTING)
        elif u.path.startswith("/Album"):
            trav = album.startswith("../") and album.rstrip("/").endswith("/etc")
            if MODE == "vuln" and trav:
                self._send(200, LISTING)
            elif MODE == "error" and trav:
                self._send(500, "<HTML><BODY>Error: group passwd Prev 20</BODY></HTML>")
            elif MODE == "vuln":
                self._send(200, "<HTML><BODY><H1>Album</H1>No such album</BODY></HTML>")
            else:
                self._send(404, "<HTML><BODY><H1>404 Not Found</H1></BODY></HTML>")
        else:
            self._send(404, "<HTML><BODY><H1>404 Not Found</H1></BODY></HTML>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
