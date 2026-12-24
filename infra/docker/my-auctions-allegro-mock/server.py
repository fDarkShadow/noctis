#!/usr/bin/env python3
"""Mock of WordPress with My auctions allegro for CVE-2025-12851.
ALLEGRO_MODE: vuln (the controller parameter loads wp-links-opml.php), patched (names with "." or "/" are refused),
catchall (a server that answers the OPML document to any request naming it)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ALLEGRO_MODE", "patched")
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for Blog</title>\n'
        '\t</head>\n\t<body>\n\t</body>\n</opml>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        controller = parse_qs(url.query).get("controller", [""])[0]
        loads = MODE == "vuln" and controller == "../../../../../wp-links-opml"
        if loads or (MODE == "catchall" and "wp-links-opml" in controller):
            self._send(200, OPML, "text/xml; charset=UTF-8")
        else:
            self._send(200, "<html><body>Just another WordPress site</body></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
