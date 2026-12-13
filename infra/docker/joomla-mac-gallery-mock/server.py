#!/usr/bin/env python3
"""Mock for the Joomla! Mac Gallery component arbitrary file download.

MACGALLERY_MODE
  vuln    : /joomla/index.php?option=com_macgallery&view=download&albumid=../../web.config.txt serves web.config.txt.
  patched : the albumid is confined to the album files (404 otherwise).
  blanket : web.config.txt for every request.
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MACGALLERY_MODE", "patched")
WEB_CONFIG = ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n<system.webServer>\n<rewrite>\n"
              "<rules>\n<rule name=\"Joomla! Rule 1\" stopProcessing=\"true\"></rule>\n</rules>\n</rewrite>\n"
              "</system.webServer>\n</configuration>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        q = parse_qs(query)
        if MODE == "blanket":
            self._send(200, WEB_CONFIG)
        elif (MODE == "vuln" and path == "/joomla/index.php" and q.get("option") == ["com_macgallery"]
              and q.get("view") == ["download"] and q.get("albumid") == ["../../web.config.txt"]):
            self._send(200, WEB_CONFIG)
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
