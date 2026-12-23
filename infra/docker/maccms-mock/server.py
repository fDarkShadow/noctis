#!/usr/bin/env python3
"""MacCMS v10 home page, default theme includes of 2026.1000.4053 and 4054."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MACCMS_MODE", "patched") == "vuln"
# maccms | other (same script name, not MacCMS)
VARIANT = os.environ.get("MACCMS_VARIANT", "maccms")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        revision = "202604261445" if VULN_MODE else "202607151300"
        jsvar = 'var maccms = {\n    "path": "",\n    "path_tpl": "/template/default"\n};' if VARIANT == "maccms" else ""
        body = ('<html><head><script defer src="/template/default/asset/js/head-defer-public.js?v=%s"></script>'
                '<script>\n%s\n</script></head><body></body></html>' % (revision, jsvar)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
