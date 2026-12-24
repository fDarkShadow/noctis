#!/usr/bin/env python3
"""YesWiki upload form mock (CVE-2025-46349).

YESWIKI_MODE: vuln (file name echoed raw), patched (4.5.4: unknown file, no form), escaped (form shown, name
escaped), echo (not YesWiki: echoes the decoded query). PREFIX: install subpath."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("YESWIKI_MODE", "patched")
PREFIX = os.environ.get("PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = unquote(url.query)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % query)
            return
        if url.path != PREFIX + "/" or not query.startswith("PagePrincipale/upload&file="):
            self._send(404, "Not found")
            return
        name = query.split("file=", 1)[1]
        if MODE == "patched":
            self._send(200, '<html><body><div class="page"></div></body></html>')
            return
        if MODE == "escaped":
            name = html.escape(name)
        self._send(200, '<h3>Upload form for file %s</h3>\n<form name="frmUpload" method="POST">\n'
                        '\t<input type="hidden" name="file" value="%s" />\n</form>' % (name, name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
