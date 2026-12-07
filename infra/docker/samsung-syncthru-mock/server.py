#!/usr/bin/env python3
# Mock for Samsung SyncThru Web Service (CVE-2018-14904) — ruiFw_pid reflected
# XSS on /sws/leftmenu.jsp.
#
# Vuln mode: ruiFw_pid is written into an inline script unescaped.
# Patched mode: the parameter is HTML-encoded.
# Other paths return 404 in both modes.
import html
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SYNCTHRU_MODE", "patched") == "vuln"

PAGE = (
    "<html><head><title>SyncThru Web Service</title></head><body>"
    "<script>var frame = 'swsLeftMenuFrame'; var id = '{id}'; var title = '{title}';"
    " var pid = {pid};</script>"
    "<div id='swsLeftMenuFrame'></div></body></html>"
)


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
        u = urlsplit(self.path)
        if u.path == "/sws/leftmenu.jsp":
            q = parse_qs(u.query)
            vals = {k: q.get(p, [""])[0] for k, p in
                    (("id", "ruiFw_id"), ("title", "ruiFw_title"), ("pid", "ruiFw_pid"))}
            if not VULN_MODE:
                vals = {k: html.escape(v, quote=True) for k, v in vals.items()}
            # the id/title are quoted in the page, as on the device; pid is
            # emitted raw in a script block (the vulnerable sink)
            vals["pid"] = "'" + vals["pid"] + "'"
            self._send(200, PAGE.format(**vals))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
