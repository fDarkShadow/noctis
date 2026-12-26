#!/usr/bin/env python3
"""mailcow API log script (CVE-2024-41959). PRODUCT=other serves another script."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MAILCOW41959_MODE", "patched")

COLUMN = """        {
          title: 'URI',
          data: 'uri',
          defaultContent: '',
          className: 'dtr-col-md dtr-break-all'%s
        },
"""
ESCAPE = """,
          render: function (data, type) {
            return escapeHtml(data);
          }"""


def script():
    return ("function draw_api_logs() {\n  $('#api_log').DataTable({\n      ajax: {url: \"/api/v1/get/logs/api\"},\n"
            "      columns: [\n" + COLUMN % ("" if MODE == "vuln" else ESCAPE) + "      ]\n  });\n}\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/js/site/debug.js":
            self._send(404, "Not Found")
        elif os.environ.get("PRODUCT") == "other":
            self._send(200, "function draw_api_logs() {}\n", "application/javascript")
        else:
            self._send(200, script(), "application/javascript")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
