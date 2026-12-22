#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LYRION_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[files]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return "nginx" if MODE == "other" else "Lyrion Music Server (9.2.0 - 1779973211)"

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        unix = p.startswith("/%2flms%2fHTML%2f") and p.endswith("etc%2fpasswd?Content-Type=text/plain")
        package = p.startswith("/%2fusr%2fshare%2fsqueezeboxserver%2f") and p.endswith("Content-Type=text/plain")
        if (MODE in ("vuln", "other") and unix) or (MODE == "package" and package):
            self._send(200, PASSWD)
        elif MODE == "windows" and p.startswith("/html/..%2f") and p.endswith("win.ini"):
            self._send(200, WININI)
        elif p == "/":
            self._send(200, "<title>Lyrion Music Server</title>", "text/html")
        else:
            self._send(404, "404 Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
