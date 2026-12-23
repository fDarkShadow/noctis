#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SPIP_ACS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if MODE != "other":
            self.send_header("Composed-By", "SPIP 4.4.0 @ www.spip.net")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != "/spip.php":
            self._send(404, "Not found")
        elif query.get("action") != ["wrap"]:
            self._send(200, "<html><body>Home</body></html>")
        elif MODE == "patched":
            self._send(404, "<div class='corps'>Fichier <code>wrap</code> introuvable.</div>")
        elif MODE == "catchall" or query.get("cadre") == ["/etc/passwd"]:
            # "catchall": returns the account list whatever is asked; not reported.
            self._send(200, PASSWD)
        else:
            self._send(200, "<b>Warning</b>: include(): Failed opening for inclusion")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
