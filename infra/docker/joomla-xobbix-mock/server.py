#!/usr/bin/env python3
"""Mock for CVE-2010-5053 (Joomla! com_xobbix prodid SQL injection).
Vuln: evaluates the injected UNION row's CONCAT(0x4e4f43544953,a*b,0x454e44) like MySQL would and
prints it in the product description column. Patched: casts prodid to int, ignores the injection."""
import os, re, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("XOBBIX_MODE", "patched") == "vuln"
CONCAT = re.compile(r"concat\(0x4e4f43544953,(\d+)\*(\d+),0x454e44\)", re.I)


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
        if u.path not in ("/index.php", "/joomla/index.php") or q.get("option") != ["com_xobbix"]:
            return self._send(404, "Not found")
        prodid = q.get("prodid", ["1"])[0]
        m = CONCAT.search(prodid) if VULN and "union" in prodid.lower() else None
        if m:
            desc = "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2)))
        else:
            desc = "No product found" if not prodid.lstrip("-").isdigit() or int(prodid) < 0 else "Sample product"
        self._send(200, "<html><body><h1>Shop</h1><div class='prod_desc'>%s</div></body></html>" % desc)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
