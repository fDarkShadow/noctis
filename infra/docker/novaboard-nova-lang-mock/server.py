#!/usr/bin/env python3
"""Mock for the NovaBoard nova_lang cookie local file inclusion.

NOVABOARD_MODE
  vuln    : /novaboard/index.php includes the file named by the nova_lang
            cookie (trailing /. segments cut off, ../ resolved).
  patched : the cookie is ignored.
  blanket : the passwd content for every request.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NOVABOARD_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
}
PAGE = "<html><head><title>NovaBoard</title></head><body>Forum</body></html>"


def cookie_value(header, name):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "blanket":
            self._send(200, FILES["/etc/passwd"])
            return
        if path != "/novaboard/index.php":
            self._send(404, "not found")
            return
        lang = cookie_value(self.headers.get("Cookie"), "nova_lang")
        if MODE == "vuln" and lang:
            while lang.endswith("/."):
                lang = lang[:-2]
            target = posixpath.normpath("/var/www/novaboard/lang/" + lang)
            if target in FILES:
                self._send(200, PAGE + FILES[target])
                return
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
