#!/usr/bin/env python3
"""Gnew 2013.1 mock — users/login.php gnew_language cookie traversal
(CVE-2013-5639) and news/send.php news_id reflection (CVE-2013-7368).

Environment:
  GNEW_MODE  vuln | patched (default)
  GNEW_DIR   install path ("" = web root by default)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("GNEW_MODE", "patched") == "vuln"
DIR = os.environ.get("GNEW_DIR", "").rstrip("/")

PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == DIR + "/news/index.php":
            self._send(200, "<html><head><title>Gnew</title></head><body>"
                       "<h1><a href=\"index.php\">Gnew</a></h1><p>Latest news</p></body></html>")
        elif path == DIR + "/users/login.php":
            cookie = self.headers.get("Cookie", "")
            m = re.search(r"gnew_language=([^;]*)", cookie)
            lang = m.group(1) if m else "english"
            page = "<html><body><h2>Login</h2><form method=\"post\"></form></body></html>"
            if VULN and "../" in lang and lang.endswith("etc/passwd%00"):
                page = PASSWD + page
            elif VULN and "../" in lang:
                page = ("<b>Warning</b>: include(languages/%s): failed to open stream: "
                        "No such file or directory<br>\n" % html.escape(lang)) + page
            self._send(200, page)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1")
        if path == DIR + "/news/send.php":
            m = re.search(r"news_id=([^&]*)", body)
            nid = m.group(1) if m else ""
            shown = nid if VULN else html.escape(nid)
            self._send(200, "<html><body>Query error near '%s'</body></html>" % shown)
        else:
            self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
