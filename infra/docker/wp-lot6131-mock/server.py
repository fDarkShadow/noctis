#!/usr/bin/env python3
"""WordPress plugin mock: one public readme and the taxo_ajax action of Advance WP Query Search Filter.

WPM_PATH/WPM_BODY  public text file and its content, served under WPM_PREFIX
AWQ_AJAX           "" or "inactive": WordPress answers "0"; "vuln": counter written as sent;
                   "patched": escaped
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PATH = os.environ.get("WPM_PATH", "")
BODY = os.environ.get("WPM_BODY", "").replace("\\n", "\n")
PREFIX = os.environ.get("WPM_PREFIX", "")
AJAX = os.environ.get("AWQ_AJAX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PATH and urlsplit(self.path).path == PREFIX + PATH:
            self._send(200, BODY, "text/plain; charset=UTF-8")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
            return
        if AJAX not in ("vuln", "patched") or form.get("action") != ["taxo_ajax"]:
            self._send(400, "0")
            return
        # WordPress adds slashes to the posted value before the plugin reads it
        c = form.get("counter", [""])[0]
        c = c.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")
        if AJAX == "patched":
            c = html.escape(c)
        self._send(200, '<tr style="background:#BEF781"><td><input type="hidden" id="taxcounter" name="counter" value="%s"/>'
                   '<select id="taxo" name="awqsf[taxo][%s][taxname]"><option value="category" >category</option></select></td></tr>' % (c, c))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
