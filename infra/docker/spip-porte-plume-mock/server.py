#!/usr/bin/env python3
"""SPIP porte_plume preview (CVE-2024-7954).

SPIP_MODE  vuln     PHP in the link of a model tag is evaluated
           patched  empty preview for anonymous visitors
           echo     the text is shown back unevaluated
SPIP_DIR   optional sub-directory (e.g. /spip)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SPIP_MODE", "patched")
BASE = os.environ.get("SPIP_DIR", "")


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

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if self.path != BASE + "/index.php?action=porte_plume_previsu":
            return self._send(404, "Not found")
        text = form.get("data", [""])[0]
        shown = ""
        if MODE == "vuln":
            m = re.search(r"<\?php echo (\d+)\*(\d+); \?>", text)
            if m and "<img111111>" in text:
                shown = "<p>AA_<a href='URL'>%d\"&gt;</a>_BB</p>" % (int(m.group(1)) * int(m.group(2)))
        elif MODE == "echo":
            shown = "<p>%s</p>" % text.replace("<", "&lt;")
        self._send(200, '<div class="preview">\n%s\n</div>' % shown)

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
