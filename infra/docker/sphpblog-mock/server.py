#!/usr/bin/env python3
# Mock for CVE-2005-0214 — Simple PHP Blog comments.php entry traversal
# (reconstructed from the advisory and the OpenVAS check: the entry value is joined to the
# blog's content folder with no "../" filtering and the file is printed).
#
# SPHPBLOG_MODE
#   vuln     : traversal prints files (linux passwd / windows win.ini)
#   patched  : entry is validated; unknown entry → empty page
#   blanket  : prints /etc/passwd for every request — the control must keep it clean
#   honeypot : prints a fake passwd for any entry ENDING in etc/passwd
# SPHPBLOG_DIR
#   blog folder, default "" (web root); other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SPHPBLOG_MODE", "patched")
DIR = os.environ.get("SPHPBLOG_DIR", "")
FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n",
}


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
        parts = urlsplit(self.path)
        if parts.path != DIR + "/comments.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        entry = q.get("entry", "")
        if MODE == "blanket":
            self._send(200, "<html><body><pre>%s</pre></body></html>" % FILES["etc/passwd"])
            return
        if MODE == "honeypot" and entry.endswith("etc/passwd"):
            self._send(200, "<html><body><pre>%s</pre></body></html>" % FILES["etc/passwd"])
            return
        if MODE in ("vuln", "honeypot"):
            # content/05/01/ + entry, then "../" resolved by the filesystem
            p = posixpath.normpath("/content/%s/%s/%s" % (q.get("y", ""), q.get("m", ""), entry))
            body = FILES.get(p.lstrip("/"))
            if body is not None:
                self._send(200, "<html><body><pre>%s</pre></body></html>" % body)
                return
        self._send(200, "<html><body>No comments</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
