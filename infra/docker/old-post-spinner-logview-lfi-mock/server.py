#!/usr/bin/env python3
"""Mock for the WordPress Old Post Spinner logview.php ops_file parameter traversal.

OPSFILE_MODE
  vuln    : /wp-content/plugins/old-post-spinner/logview.php includes the file named by the ops_file parameter
            (../ resolved).
  patched : the parameter is ignored.
  blanket : the passwd content for every request.
"""
import os
import posixpath
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OPSFILE_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
}
PAGE = "<html><head><title>the WordPress OPS Old Post Spinner plugin</title></head><body>the WordPress OPS Old Post Spinner plugin CMS</body></html>"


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
        if path != "/wp-content/plugins/old-post-spinner/logview.php":
            self._send(404, "not found")
            return
        page = parse_qs(query).get("ops_file", [None])[0]
        if MODE == "vuln" and page:
            target = posixpath.normpath("/var/www/app/data/" + page.split("\x00")[0])
            if target in FILES:
                self._send(200, PAGE + FILES[target])
                return
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
