#!/usr/bin/env python3
"""FCKeditor spellchecker.php textinputs XSS mock under /fckeditor.

FCK_MODE:
  vuln     POST .../spellchecker.php writes the textinputs keys unescaped
  patched  the keys are HTML-escaped
  echo     honeypot: every POST under the server-scripts directory writes the keys back (control suppresses)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FCK_MODE", "patched")
DIR = "/fckeditor/editor/dialog/fck_spellerpages/spellerpages/server-scripts/"
SCRIPT = DIR + "spellchecker.php"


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

    @staticmethod
    def _page(keys):
        return "<html><head><title>spell</title></head><body><script>var words = [];\nvar input = '%s';</script></body></html>" % keys

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        p = urlsplit(self.path).path
        if p == SCRIPT or (MODE == "echo" and p.startswith(DIR)):
            keys = "".join(k[len("textinputs["):-1] for k in parse_qs(body) if k.startswith("textinputs[") and k.endswith("]"))
            if MODE == "patched":
                keys = html.escape(keys, quote=True)
            return self._send(200, self._page(keys))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
