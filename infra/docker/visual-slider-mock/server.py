#!/usr/bin/env python3
"""Visual Slider mock: the vs_template_save AJAX action (CVE-2025-23448).

vuln mode answers like the plugin's 1.1.1 release: "id" goes into the attributes unescaped, quotes slashed as
WordPress does. patched mode answers "0" with status 400, as WordPress does when visitors have no handler.
VS_LAYOUT: "other" = another page echoes the value unescaped, without the plugin's markup.
VS_BASE: WordPress installed in a subdirectory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("VS_MODE", "patched") == "vuln"
LAYOUT = os.environ.get("VS_LAYOUT", "plugin")
BASE = os.environ.get("VS_BASE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != BASE + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found", "text/plain")
        elif query.get("action") != ["vs_template_save"] or not VULN:
            self._send(400, "0")
        else:
            value = query.get("id", [""])[0].replace("\\", "\\\\").replace('"', '\\"')
            if LAYOUT == "other":
                self._send(200, f"<p>Unknown value {value}</p>")
            else:
                self._send(200, f'<div id="vs_template" class="vs_template vs_template_save_options vs_options  vs_template_{value}" data-id="{value}"></div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
