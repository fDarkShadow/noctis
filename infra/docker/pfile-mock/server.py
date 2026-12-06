#!/usr/bin/env python3
"""pFile 1.02 mock — kommentar.php reflected XSS (filecat in the form action).

Environment:
  PFILE_MODE   vuln | patched (filecat HTML-encoded)
  PFILE_DIR    install path ("/pfile" by default, "" = web root)
  PFILE_PAGE   default | decoy
                 decoy: generic reflector that does not print the pFile form
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("PFILE_MODE", "patched")
DIR = os.environ.get("PFILE_DIR", "/pfile").rstrip("/")
PAGE = os.environ.get("PFILE_PAGE", "default")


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
        u = urlsplit(self.path)
        if u.path != DIR + "/kommentar.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        cat = q.get("filecat", [""])[0]
        fid = q.get("fileid", ["0"])[0]
        if MODE != "vuln" and PAGE != "decoy":
            cat = html.escape(cat)
            fid = html.escape(fid)
        if PAGE == "decoy":
            body = "<p>You searched for: %s</p>" % cat
        else:
            body = ('<h2>Comment</h2><FORM METHOD="POST" '
                    'ACTION="kommentar.php?fileid=%s&filecat=%s">'
                    '<TEXTAREA NAME="text"></TEXTAREA></FORM>' % (fid, cat))
        self._send(200, "<html><head><title>pFile</title></head><body>%s</body></html>" % body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
