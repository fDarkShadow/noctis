#!/usr/bin/env python3
"""WeBid <= 1.0.5 loader.php js parameter directory traversal mock (no CVE).

WBL_MODE
  vuln      /WeBid/index.php is a WeBid page; /WeBid/loader.php?js=<traversal><file>%00.js; returns the file
  patched   loader.php only serves whitelisted scripts: the traversal returns nothing
  catchall  every path is a WeBid page and returns a passwd entry and win.ini sections (the absent-file control must keep it clean)
"""
import os
from urllib.parse import urlsplit, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WBL_MODE", "patched")
INDEX = "<html><body>>WeBid< >Login< >Register now >Sell an item</body></html>"
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "[fonts]\n[extensions]\n"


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
        u = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, INDEX + PASSWD + WININI)
        if u.path == "/WeBid/index.php":
            return self._send(200, INDEX)
        if u.path == "/WeBid/loader.php" and u.query.startswith("js="):
            js = unquote(u.query[3:])
            if MODE == "vuln" and js.startswith("../") and js.endswith("\x00.js;"):
                f = js[:-len("\x00.js;")].replace("../", "").strip("/")
                if f == "etc/passwd":
                    return self._send(200, PASSWD)
                if f == "windows/win.ini":
                    return self._send(200, WININI)
                return self._send(200, "/* missing */")
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
