#!/usr/bin/env python3
"""phpUploader home page mock for CVE-2026-56124.
Modes (PHPUPLOADER_MODE): vuln (2.0.1 with one upload), empty (2.0.1, no upload), patched (2.0.2), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PHPUPLOADER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            self._send(404, "Not found")
            return
        if MODE == "other":
            self._send(200, "<title>PHP Uploader</title><script>window.fileData = [];</script>")
            return
        public = '"id":1,"origin_file_name":"a.zip","comment":"c","size":1,"count":0,"input_date":1'
        rows = {
            "vuln": '[{%s,"stored_file_name":"s1.zip","del_key_hash":"h","ip_address":"10.0.0.1"}]' % public,
            "empty": "[]",
            "patched": "[{%s}]" % public,
        }[MODE]
        version = "2.0.2" if MODE == "patched" else "2.0.1"
        self._send(200, '<title>PHP Uploader</title>\n<p>@<a\n      href="https://github.com/shimosyan/phpUploader"\n'
                        '      target="_blank">shimosyan/phpUploader</a> v%s (GitHub)</p>\n'
                        '<script>\n  window.fileData = %s;\n</script>\n' % (version, rows))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
