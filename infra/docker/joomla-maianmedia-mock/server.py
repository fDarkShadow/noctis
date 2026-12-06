#!/usr/bin/env python3
"""Mock for CVE-2010-4739 (Joomla! com_maianmedia cat SQL injection).
Vuln: evaluates the injected 17-column UNION row's CONCAT(0x4e4f43544953,a*b,0x454e44) like MySQL would and
prints it as the third column (the music title). Patched: casts cat to int, ignores the injection."""
import os, re, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MAIANMEDIA_MODE", "patched") == "vuln"
CONCAT = re.compile(r"1,2,concat\(0x4e4f43544953,(\d+)\*(\d+),0x454e44\),4,5,6,7,8,9,10,11,12,13,14,15,16,17", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path not in ("/index.php", "/joomla/index.php") or q.get("option") != ["com_maianmedia"]:
            return self._send(404, "Not found")
        cat = q.get("cat", ["1"])[0]
        m = CONCAT.search(cat.replace(" ", "")) if VULN and "union" in cat.lower() else None
        if m:
            title = "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2)))
        else:
            title = "No music found" if not cat.lstrip("-").isdigit() or int(cat) < 0 else "Sample track"
        self._send(200, "<html><body><h1>Maian Media</h1><div class='music_title'>%s</div></body></html>" % title)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
