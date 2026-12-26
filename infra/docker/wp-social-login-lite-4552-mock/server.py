#!/usr/bin/env python3
"""Social Login Lite For WooCommerce (CVE-2024-4552).

PSL_MODE:
  vuln      / 1.6.0 active: readme and login script on the home page
  inactive  / 1.6.0 readme only
  noreadme  / login script, readme blocked
  patched   / 1.6.1 readme, no script (no real fixed release exists)
  patched-active / 1.6.1 readme with the script
  other     / another site
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("PSL_MODE", "patched")
README = "/wp-content/plugins/social-login-lite-for-woocommerce/readme.txt"
SCRIPT = ("<script>var app_id = '';\nvar login_nonce = '2cdb8ac103';\nfunction getUserInfo(){ var data = {\n"
          "'action': 'psl_data_retrive',\n'security': login_nonce }; }</script>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == README and MODE not in ("noreadme", "other"):
            ver = "1.6.1" if MODE.startswith("patched") else "1.6.0"
            # the real readme ends its lines with a lone CR
            return self._send(200, "=== Social Login Lite For WooCommerce ===\rContributors: phoeniixx\rStable tag: " + ver + "\r", "text/plain")
        if path == "/":
            script = SCRIPT if MODE in ("vuln", "noreadme", "patched-active") else ""
            return self._send(200, "<html><head>" + script + "</head><body>shop</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
