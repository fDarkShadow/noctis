#!/usr/bin/env python3
"""WordPress Abtest plugin local file inclusion mock (no CVE).

WAB_MODE
  vuln      abtest_admin.php?action=../../../../wp-links-opml returns the OPML document
  patched   the plugin script answers 404
  catchall  every path returns the OPML document (the absent-include control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WAB_MODE", "patched")
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links for WordPress</title></head>\n<body></body>\n</opml>\n'
PATH = "/wp-content/plugins/abtest-master/abtest_admin.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, OPML)
        if MODE == "vuln" and self.path == PATH + "?action=../../../../wp-links-opml":
            return self._send(200, OPML)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
