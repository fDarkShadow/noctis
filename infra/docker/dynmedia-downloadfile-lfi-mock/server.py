#!/usr/bin/env python3
"""Mock for the DynMedia Pro downloadfile.php dwnfile local file disclosure.

DYNMEDIA_MODE
  vuln    : /cms/downloadfile.php streams the file named by dwnfile
            (../ resolved relative to the download folder).
  patched : the parameter is ignored.
  blanket : the passwd content for every request.
"""
import os
import posixpath
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DYNMEDIA_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
}
PAGE = "<html><head><title>DynMedia</title></head><body>Downloads</body></html>"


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
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            self._send(200, FILES["/etc/passwd"])
            return
        if path != "/cms/downloadfile.php":
            self._send(404, "not found")
            return
        name = parse_qs(query).get("dwnfile", [None])[0]
        if MODE == "vuln" and name:
            target = posixpath.normpath("/var/www/cms/downloads/" + name)
            if target in FILES:
                self._send(200, FILES[target])
                return
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
