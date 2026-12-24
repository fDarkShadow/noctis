#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln | patched | inactive (readme only) | blocked (admin-ajax filtered) | other (catch-all without the plugin)
MODE = os.environ.get("SUC_MODE", "patched")

EDITOR = ('<div class="container"><form method="post" id="submit_user_cap">'
          '<select id="admin_menu_list" name="user_caps[]" class="selectpicker" multiple>'
          '<option value="read">Read</option></select>'
          '<select class="selectpicker" id="targeted_user" name="targeted_user">'
          '<option value="1">admin</option></select></form></div>')
README = "=== Simple User Capabilities ===\nContributors: noctis\nStable tag: {}\n\nManage user capabilities.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            self._send(200, "<html><body>Welcome</body></html>")
        elif self.path == "/wp-content/plugins/simple-user-capabilities/readme.txt":
            # "patched" stands for a later release that no longer exposes the actions
            self._send(200, README.format("1.1" if MODE == "patched" else "1.0"), "text/plain")
        elif self.path == "/wp-admin/admin-ajax.php?action=user_capabilities&user_id=1":
            if MODE == "vuln":
                self._send(200, EDITOR)
            elif MODE == "blocked":
                self._send(403, "Forbidden")
            else:
                self._send(400, "0")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
