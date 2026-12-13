#!/usr/bin/env python3
"""PHPmyGallery _conf/ delsettings file disclosure mock (no CVE).

PMG_MODE
  vuln      /gallery/_conf/?action=delsettings&group=<traversal>etc/passwd shows the file; other names show nothing
  patched   the group parameter is sanitised, no file content
  catchall  every path answers 200 with the passwd content
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PMG_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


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
        q = parse_qs(u.query)
        if MODE == "catchall":
            self._send(200, PASSWD)
        elif u.path == "/gallery/_conf/" and q.get("action") == ["delsettings"]:
            g = q.get("group", [""])[0]  # one decode by parse_qs, the app decodes the second %25 level
            if MODE == "vuln" and g.replace("%2F", "/").replace("%2f", "/").endswith("/etc/passwd%00.jpg"):
                self._send(200, "<html><pre>" + PASSWD + "</pre></html>")
            else:
                self._send(200, "<html>Nothing to delete</html>")
        elif u.path == "/gallery/index.php":
            self._send(200, "<html>PHPmyGallery</html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
