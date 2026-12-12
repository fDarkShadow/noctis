#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

HOME = ('<html><body><form><p><span lxc_lang="index_Remember_me">Remember me</span></p>'
        '<span lxc_lang="index_Login">Login</span></form></body></html>')
LIVE = ('<html><body><span lxc_lang="view_Channel">Channel</span>'
        '<a id="connectAll" lxc_lang="view_Connect_all">Connect all</a></body></html>')


class Handler(BaseHTTPRequestHandler):
    server_version = "JAWS/1.0"
    sys_version = ""

    def log_message(self, *args): pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode = os.environ.get("DVRWEB_MODE", "patched")
        u = urlsplit(self.path)
        if u.path == "/":
            self._send(200, HOME)
        elif mode == "always":
            # a server that answers every request like the vulnerable device
            if u.path == "/shell":
                self._send(200, "uid=0(root) gid=0(root)\n")
            else:
                self._send(200, LIVE)
        elif mode == "vuln" and u.path == "/shell":
            self._send(200, "uid=0(root) gid=0(root)\n" if u.query == "id" else "sh: %s: not found\n" % u.query)
        elif mode == "vuln" and u.path in ("/view2.html", "/main.html"):
            self._send(200, LIVE)
        else:
            self._send(302, "", [("Location", "/")])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
