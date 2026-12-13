#!/usr/bin/env python3
"""TFTgallery mock — CVE-2009-3912 (index.php album parameter directory traversal).

TFT_MODE:
  vuln      index.php resolves ?album= (literal or %2f-encoded ../, NUL cut) against a fake file system.
  encoded   same, but a literal ../ in the query is filtered; only %2f-encoded ones work.
  windows   same, with a Windows file system (windows/win.ini).
  patched   album is confined to the gallery (traversal ignored).
  decoy     traversable index.php that does not name the product (gate; clean).
  blanket   passwd content for every request, index.php names the product (the absent-directory
            control must expose it; clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("TFT_MODE", "patched")
DIRS = ("", "/tftgallery", "/gallery", "/photos")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n"


def fs_read(album):
    """Resolve the album value like a naive include: strip a NUL cut, require climbing out of the gallery."""
    album = album.split("\0", 1)[0]
    if not album.startswith("../"):
        return None
    rest = album
    while rest.startswith("../"):
        rest = rest[3:]
    if MODE == "windows":
        return WININI if rest == "windows/win.ini" else None
    return PASSWD if rest == "etc/passwd" else None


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
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            return self._send(200, "<html><body>TFTgallery\n%s</body></html>" % PASSWD)
        for d in DIRS:
            if path == d + "/index.php":
                name = "Other Gallery" if MODE == "decoy" else "TFTgallery"
                album = ""
                for part in query.split("&"):
                    if part.startswith("album="):
                        album = unquote(part[6:])
                body = ""
                if MODE == "encoded" and "../" in query:
                    album = ""
                if MODE in ("vuln", "windows", "decoy", "encoded"):
                    body = fs_read(album) or ""
                return self._send(200, "<html><head><title>%s</title></head><body>%s powered<pre>%s</pre></body></html>"
                                  % (name, name, body))
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
