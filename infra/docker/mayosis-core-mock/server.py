#!/usr/bin/env python3
"""WordPress with the Mayosis Core plugin for CVE-2025-1565.

MAYOSIS_MODE=vuln|patched. MAYOSIS_VARIANT: "asset" (no readme, the home page links a plugin asset),
"libs" (no readme, only bundled libraries and unversioned assets carry a number), "other" (no plugin)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("MAYOSIS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MAYOSIS_VARIANT", "")
VERSION = "5.4.1" if VULN else "5.4.2"
README = f"""=== Mayosis Core ===
Contributors: teconce
Stable tag: {VERSION}
"""
BASE = "/wp-content/plugins/mayosis-core"


def home():
    links = []
    if VARIANT == "asset":
        links = [f"{BASE}/public/css/mayosis-public.css?ver={VERSION}"]
    elif VARIANT == "libs":
        links = [f"{BASE}/assets/js/swiper.min.js?ver=4.5.1", f"{BASE}/library/select2/select2.js?ver=4.0.13",
                 f"{BASE}/public/css/mayosis-public.css?ver=5.2.1",
                 f"{BASE}/assets/js/wavesurfer.min.js?ver=4.6.0", f"{BASE}/public/js/mayosis-public.js?ver=1.0.0"]
    tags = "".join(f'<link rel="stylesheet" href="{href}" />' for href in links)
    return f'<html><head><meta name="generator" content="WordPress 5.2.1" />{tags}</head><body>Store</body></html>'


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
        if self.path == BASE + "/readme.txt" and VARIANT == "":
            self._send(200, README, "text/plain")
        elif self.path == "/":
            self._send(200, home())
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
