#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Wing FTP web login and file list. Every mode accepts an anonymous name followed by a NUL byte, as fixed
# releases do; only vuln runs the print() added after the NUL. Nothing is executed: the product is computed.
MODE = os.environ.get("WINGFTP_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/plain", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    sessions = {}

    def version_string(self):
        return "Wing FTP Server(UNREGISTERED)"

    def _cookie(self):
        m = re.search(r"UID=([0-9a-f]+)", self.headers.get("Cookie") or "")
        return m.group(1) if m else ""

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path == "/loginok.html":
            m = re.search(r"username=([^&]*)", body)
            user = m.group(1) if m else ""
            if user.split("%00")[0] != "anonymous":
                return self._send(200, "<script>alert('User or password is incorrect')</script>", "text/html")
            uid = os.urandom(32).hex()
            Handler.sessions[uid] = user
            return self._send(200, "<script>location.href='main.html'</script>", "text/html",
                              [("Set-Cookie", "UID=%s; path=/; HttpOnly" % uid)])
        if self.path == "/dir.html":
            user = Handler.sessions.get(self._cookie())
            if user is None:
                return self._send(200, "<script>location.href='login.html'</script>", "text/html")
            out = ""
            m = re.fullmatch(r"anonymous%00%5D%5D%0Dprint\((\d+)\*(\d+)\)%0D--", user)
            if MODE == "vuln" and m:
                a, b = [int(x) for x in m.groups()]
                out = "%d\n" % (a * b)
            return self._send(200, out + "<?xml version='1.0'?><alldata><nowdir>/</nowdir></alldata>", "text/xml")
        self._send(404, "not found")

    def do_GET(self):
        if self.path == "/login.html":
            return self._send(200, "<title>Wing FTP Server Web Client</title>", "text/html")
        if self.path == "/logout.html":
            Handler.sessions.pop(self._cookie(), None)
            return self._send(200, "<script>location.href='login.html'</script>", "text/html")
        self._send(404, "not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
