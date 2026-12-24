#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("YONYOU_NC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_POST(self):
        data = self._body()
        if self.path != "/servlet/~ic/bsh.servlet.BshServlet" or not VULN:
            return self._send(404, "Not Found")
        script = parse_qs(data).get("bsh.script", [""])[0]
        # "echo": the form shows the script back without running it.
        out = ""
        m = re.search(r'print\("noctis" \+ \((\d+) \* (\d+)\)\);', script)
        if m and VARIANT != "echo":
            out = "noctis%d" % (int(m[1]) * int(m[2]))
        self._send(200, "<html><head><title>BeanShell Test Servlet</title></head><body>"
                        "<h2>BeanShell Test Servlet</h2><h2>Script Output</h2><pre>%s</pre>"
                        "<textarea>%s</textarea></body></html>" % (out, script))

    def do_GET(self):
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
