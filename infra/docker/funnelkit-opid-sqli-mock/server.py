#!/usr/bin/env python3
"""WordPress with FunnelKit Funnel Builder for CVE-2025-14169.

FUNNEL_MODE=vuln|patched. FUNNEL_VARIANT: "nohead" (the theme prints no opt-in data: readme only),
"other" (no plugin, and a home page that echoes its query string)."""
import os
import re
from urllib.parse import parse_qs, unquote, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("FUNNEL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("FUNNEL_VARIANT", "")
VERSION = "3.13.1.5" if VULN else "3.13.1.6"
README = f"""=== FunnelKit - Funnel Builder for WooCommerce Checkout ===
Contributors: amans2k, xlplugins, teamwoofunnels
Requires at least: 5.4.0
Stable tag: {VERSION}
"""
UNION = re.compile(r"^x' UNION SELECT (\d+)\*(\d+),0,0,0,'x','noctis','\{\}','2025-01-01' -- -$")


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
        if VARIANT == "other":
            self._send(200, f"<html><body>You asked for {unquote(self.path)}</body></html>")
        elif url.path == "/wp-content/plugins/funnel-builder/readme.txt":
            self._send(200, README, "text/plain")
        elif url.path == "/":
            head = ""
            m = UNION.match(parse_qs(url.query).get("opid", [""])[0])
            if VULN and m and VARIANT != "nohead":
                head = ('<script type="text/javascript">\n  let wffnOptinData ={"id":"%d","first_name":"",'
                        '"last_name":"","email":"noctis","phone":""};\n</script>') % (int(m[1]) * int(m[2]))
            self._send(200, f"<html><head>{head}</head><body>Shop</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
