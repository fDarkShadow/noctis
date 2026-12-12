#!/usr/bin/env python3
"""TikiWiki mock — reflected XSS in the path information of four pages (CVE-2009-1204).

Environment:
  TIKI_MODE   vuln | patched (path information HTML-encoded) | echo (TN: echoes the raw request line)
  TIKI_DIR    install path ("" = web root by default)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("TIKI_MODE", "patched")
DIR = os.environ.get("TIKI_DIR", "").rstrip("/")
PAGES = ("tiki-listpages.php", "tiki-galleries.php",
         "tiki-orphan_pages.php", "tiki-list_file_gallery.php")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            # TN: answers every request 200 and echoes the raw (decoded) request line
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % unquote(self.path))
        path = unquote(urlsplit(self.path).path)
        for page in PAGES:
            base = DIR + "/" + page
            if path == base or path.startswith(base + "/"):
                info = path[len(base):]
                shown = info if MODE == "vuln" else html.escape(info)
                return self._send(200, "<html><body><h1>Tiki</h1>"
                                       "<form action=\"%s%s\"></form></body></html>"
                                  % (base, shown))
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
