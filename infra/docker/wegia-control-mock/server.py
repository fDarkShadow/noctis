#!/usr/bin/env python3
"""WeGIA controle/control.php, modelled on releases 3.2.0 and 3.2.6."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WEGIA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=""):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        prefix = os.environ.get("WEGIA_PREFIX", "")
        if MODE == "other" or self.path != prefix + "/controle/control.php":
            self._send(404, "Not found")
        elif MODE == "vuln":
            self._send(200, "<br />\n<b>Fatal error</b>:  Uncaught Error: Call to undefined method "
                            "FuncionarioControle::noctisprobe() in /var/www/html/controle/control.php:17<br />\n")
        else:
            self._send(401, "Opera\u00e7\u00e3o negada: Cliente n\u00e3o autorizado")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
