#!/usr/bin/env python3
"""WebLibs weblibs.pl mock (CVE-2004-1221).

WEBLIBS_MODE:
  vuln       POST /weblibs.pl and /cgi-bin/weblibs.pl: the TextFile form field is read as a file
  patched    weblibs.pl only accepts its story templates: any other TextFile is refused
  reflector  honeypot: every POST answers a passwd listing (the absent-script control must suppress it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("WEBLIBS_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
PAGE = "<html><body><h1>Web Libs</h1><pre>%s</pre></body></html>"
NOT_FOUND = "<html><body><h1>404 Not Found</h1></body></html>"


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

    def do_GET(self):
        self._send(404, NOT_FOUND)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        path = self.path.split("?")[0]
        if MODE == "reflector":
            self._send(200, PAGE % PASSWD)
        elif path in ("/weblibs.pl", "/cgi-bin/weblibs.pl"):
            f = (form.get("TextFile") or [""])[0]
            if MODE == "vuln" and f == "/etc/passwd":
                self._send(200, PAGE % PASSWD)
            elif MODE == "vuln":
                self._send(200, PAGE % "")
            else:
                self._send(200, PAGE % "Sorry, that story is not available.")
        else:
            self._send(404, NOT_FOUND)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
