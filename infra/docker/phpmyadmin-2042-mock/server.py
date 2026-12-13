#!/usr/bin/env python3
"""phpMyAdmin 4.4.x/4.5.x phpseclib Crypt/AES.php + Rijndael.php path-disclosure mock (CVE-2016-2042).

Env: PMA_MODE  vuln | patched (default patched)
     PMA_BASE  install directory ("" = web root)
     PMA_DECOY=1  every path answers 200 with a page that echoes the request line
                  (a reflector) — it must not raise a finding
Vuln: GET <base>/libraries/phpseclib/Crypt/{AES,Rijndael}.php answers the PHP error that
names the script path. Patched: the library script is denied / blank.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("PMA_MODE", "patched") == "vuln"
BASE = os.environ.get("PMA_BASE", "").rstrip("/")
DECOY = os.environ.get("PMA_DECOY", "") == "1"
ROOT = "/var/www/phpMyAdmin-4.5.3/libraries/phpseclib/Crypt/"


def err(name):
    return ("<br />\n<b>Fatal error</b>:  require_once(): Failed opening required "
            "'Crypt/Base.php' (include_path='.:/usr/share/php') in "
            "<b>%s%s.php</b> on line <b>57</b><br />\n" % (ROOT, name))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.partition("?")[0]
        if DECOY:
            self._send(200, "<html><body>You requested %s</body></html>" % self.path)
            return
        for name in ("AES", "Rijndael"):
            if p == "%s/libraries/phpseclib/Crypt/%s.php" % (BASE, name):
                if VULN:
                    self._send(200, err(name))
                else:
                    self._send(200, "")
                return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
