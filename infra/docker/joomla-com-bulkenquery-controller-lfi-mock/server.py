#!/usr/bin/env python3
"""Mock for the Joomla Bulkenquery component controller parameter local file inclusion.

COMBULKENQUERY_MODE
  vuln    : /index.php includes the file named by the controller parameter
            (../ resolved).
  patched : the parameter is ignored.
  blanket : the passwd content for every request.
"""
import os
import posixpath
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COMBULKENQUERY_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
}
PAGE = "<html><head><title>the Joomla! Bulkenquery component</title></head><body>the Joomla! Bulkenquery component CMS</body></html>"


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
        if path != "/index.php":
            self._send(404, "not found")
            return
        page = parse_qs(query).get("controller", [None])[0]
        if MODE == "vuln" and page and all(parse_qs(query).get(k, [None])[0] == v for k, v in [('option', 'com_bulkenquery')]):
            target = posixpath.normpath("/var/www/app/data/" + page.split("\x00")[0])
            if target in FILES:
                self._send(200, PAGE + FILES[target])
                return
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
