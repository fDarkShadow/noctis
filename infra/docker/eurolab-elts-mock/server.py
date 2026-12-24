#!/usr/bin/env python3
# Mock of the Eurolab ELTS100 system settings page. MODE: vuln | patched | other.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ELTS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _other(self):
        # Another product that answers 200 to every path.
        self._send(200, "<html><title>Router</title><form><input name='PSW' type='password'></form>Welcome</html>")

    def do_GET(self):
        if MODE == "other":
            return self._other()
        if self.path != "/system_setup.htm":
            return self._send(200, "<html><title>ELTS100</title></html>")
        if MODE != "vuln":
            return self._send(401, "Unauthorized")
        self._send(200, "<html><title>ELTS100</title><form method='post'><input name='Loc'>"
                        "<select name='Tizo'></select><select name='Leti'></select>"
                        "<select name='Gnss'></select></form></html>")

    def do_POST(self):
        self._send(500, "unexpected write")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
