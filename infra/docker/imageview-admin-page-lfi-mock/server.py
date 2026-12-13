#!/usr/bin/env python3
"""Mock for the Imageview admin/index.php page parameter local file inclusion.

IMAGEVIEW_MODE
  vuln    : /imageview/admin/index.php includes the file named by the page
            parameter (../ resolved, a NUL byte cuts the appended suffix; the
            leading "unexisting.." component of the probe is treated as a
            directory name that the include path resolves).
  patched : the parameter is ignored.
  blanket : the passwd content for every request.
"""
import os
import posixpath
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IMAGEVIEW_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
}
PAGE = "<html><head><title>Imageview admin</title></head><body>Login</body></html>"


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
        if path != "/imageview/admin/index.php":
            self._send(404, "not found")
            return
        page = parse_qs(query).get("page", [None])[0]
        if MODE == "vuln" and page:
            page = page.split("\0", 1)[0]  # the NUL byte cuts the appended suffix
            page = page.replace("unexisting../", "unexisting/../", 1)
            target = posixpath.normpath("/var/www/imageview/admin/" + page)
            if target in FILES:
                self._send(200, PAGE + FILES[target])
                return
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
