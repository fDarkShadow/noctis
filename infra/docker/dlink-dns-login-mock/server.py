#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, cookies=()):
        body = body.encode()
        self.send_response(code)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode = os.environ.get("DLINKDNS_MODE", "patched")
        u = urlsplit(self.path)
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path != "/cgi-bin/login_mgr.cgi" or q.get("cmd") != ["login"]:
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        user = q.get("username", [""])[0]
        pw = q.get("pwd", [""])[0]
        if mode == "always" or (mode == "vuln" and user == "root" and pw == ""):
            # "always": a server that sets the cookie for whatever user name it gets
            self._send(200, "<html><script>location='/web/'</script></html>",
                       ["lang=en; path=/", "username=%s; path=/" % user, "pwd=; path=/"])
        else:
            self._send(200, "<html><body>login failed</body></html>", ["lang=en; path=/"])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
