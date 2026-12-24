#!/usr/bin/env python3
# Mock of the R.V.R TEX web interface password page. MODE: vuln | patched | other.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RVR_TEX_MODE", "patched")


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
        if self.path != "/_Passwd.html":
            return self._send(200, "<html><title>WEB-INT</title></html>")
        if MODE != "vuln":
            return self._send(401, "Unauthorized")
        self._send(200, "<html><form method='post' action='/_Passwd.html'>"
                        "<input type='password' name='PSW_User'><input type='password' name='PSW_Oper'>"
                        "<input type='password' name='PSW_Admin'></form></html>")

    def do_POST(self):
        # The test never posts: any POST is a failure of the test.
        self._send(500, "unexpected write")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
