#!/usr/bin/env python3
"""phpMyAdmin <= 3.4.5 phpmyadmin.css.php js_frame[] path-disclosure mock (CVE-2011-3646).

Env: PMA_MODE  vuln | patched (default patched)
     PMA_BASE  install directory ("" = web root)
     PMA_DECOY=1  every path answers 200 with a page that echoes the request line
                  (a reflector) — it must not raise a finding
Vuln: GET <base>/phpmyadmin.css.php?js_frame[]=... answers the PHP warning that names
the script path. Patched: the stylesheet is served without warning.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("PMA_MODE", "patched") == "vuln"
BASE = os.environ.get("PMA_BASE", "").rstrip("/")
DECOY = os.environ.get("PMA_DECOY", "") == "1"

WARN = ("<br />\n<b>Warning</b>:  Cannot modify header information - headers already sent "
        "by (output started at /var/www/phpMyAdmin-3.4.5/libraries/Theme.class.php:92) in "
        "<b>/var/www/phpMyAdmin-3.4.5/phpmyadmin.css.php</b> on line <b>40</b><br />\n")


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
        p, _, q = self.path.partition("?")
        if DECOY:
            self._send(200, "<html><body>You requested %s</body></html>" % self.path)
        elif p == BASE + "/phpmyadmin.css.php":
            if VULN and "js_frame[]" in q:
                self._send(200, WARN + "/* phpMyAdmin theme */\nbody { margin: 0; }\n")
            else:
                self._send(200, "/* phpMyAdmin theme */\nbody { margin: 0; }\n", "text/css")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
