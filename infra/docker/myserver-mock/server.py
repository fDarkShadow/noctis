#!/usr/bin/env python3
"""MyServer mock — directory listing / XSS of CVE-2005-1658 / CVE-2005-1659.

Environment:
  MYSERVER_MODE  vuln | patched (default)
  MYSERVER_PAGE  default | reflector | decoy
                   default:   MyServer home page ("<title>MyServer</title>")
                   reflector: MyServer home page, but EVERY unknown path echoes
                              the request path unescaped (generic reflection)
                   decoy:     not MyServer (other title) but echoes the path
                              of a "/.../" request unescaped
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MYSERVER_MODE", "patched") == "vuln"
PAGE = os.environ.get("MYSERVER_PAGE", "default")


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
        path = self.path
        if path == "/":
            title = "Some Site" if PAGE == "decoy" else "MyServer"
            self._send(200, "<html><head><title>%s</title></head><body>"
                       "<h1>Welcome</h1></body></html>" % title)
        elif path.startswith("/.../"):
            shown = path if (VULN or PAGE == "reflector") else html.escape(path)
            self._send(200, "<html><head><title>Index of %s</title></head>"
                       "<body><h1>Index of %s</h1><a href=\"..\">..</a>"
                       "</body></html>" % (shown, shown))
        elif PAGE == "reflector":
            self._send(404, "<html><body>Not found: %s</body></html>" % path)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
