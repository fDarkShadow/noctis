#!/usr/bin/env python3
# Mock for Agora.cgi (agoracgi.com Perl shopping cart) debug-mode cart_id
# reflected cross-site scripting (CVE-2001-1199, BID 3702, Agora 3.0a–4.0g).
#
# No source of the affected releases is reachable; the mock follows the
# advisory and the vendor's Bugtraq reply (2002-01-24): with debug mode on,
# agora.cgi 4.0x prints the cart_id it received in its diagnostic output
# "exactly as given", so a crafted cart_id runs script in the store's origin.
# Later releases escape it (and a store without debug mode never shows it).
#
# AGORA_MODE
#   vuln      : debug output prints cart_id as received (4.0c/4.0d, debug on).
#   patched   : debug output HTML-escapes cart_id (fixed release).
#   reflector : not Agora — every *.cgi path, existing or not, prints all its
#               parameters decoded and unescaped (generic reflector, must not
#               be reported thanks to the feed's absent-script control).
# AGORA_DIR  folder of agora.cgi, default /store ("" for the web root).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("AGORA_MODE", "patched")
DIR = os.environ.get("AGORA_DIR", "/store")
SCRIPT = DIR + "/agora.cgi"

PAGE = """<html>
<head><title>Agora Shopping Cart</title></head>
<body bgcolor="#FFFFFF">
<center><h2>Our Products</h2></center>
<table border="0" width="100%">
<tr><td><b>HTML</b></td><td>No products found in this category.</td></tr>
</table>
<hr>
<pre>
DEBUG (agora.cgi 4.0{minor}): cart_id changed from '{cart_id}' to '{new_id}'
</pre>
<font size="1">Powered by Agora.cgi</font>
</body>
</html>
"""

NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.22"
    sys_version = ""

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
        path = parts.path
        params = dict(parse_qsl(parts.query, keep_blank_values=True))

        if MODE == "reflector":
            if path.endswith(".cgi"):
                shown = " ".join(params.values())
                self._send(200, "<html><body>Request: " + shown + "</body></html>")
            else:
                self._send(404, NOT_FOUND)
            return

        if path == SCRIPT:
            cart_id = params.get("cart_id", "")
            new_id = "1029384756.4821"
            if MODE == "vuln":
                self._send(200, PAGE.format(minor="d", cart_id=cart_id, new_id=new_id))
            else:
                self._send(200, PAGE.format(minor="e", cart_id=html.escape(cart_id), new_id=new_id))
            return

        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
