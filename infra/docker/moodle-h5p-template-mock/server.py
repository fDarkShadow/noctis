#!/usr/bin/env python3
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOODLE_H5P_MODE", "patched")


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
        if self.path == "/h5p/templates/h5perror.mustache" and MODE in ("vuln", "patched"):
            out = "{{{ exception }}}" if MODE == "vuln" else "{{ . }}"
            self._send(200, "{{!\n    @template core_h5p/h5perror\n}}\n{{#exception}}\n<div role=\"alert\">\n    "
                       + out + "\n</div>\n{{/exception}}\n", "text/plain")
        elif MODE == "other":
            # A catch-all server that prints a template of its own.
            self._send(200, "<h1>Welcome</h1><p>{{{ exception }}}</p>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
