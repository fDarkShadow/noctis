#!/usr/bin/env python3
"""WordPress + Prodigy Commerce mock (CVE-2026-0926). Modes: vuln, patched, vuln_noinclude, other."""
import os
import json
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("PRODIGY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            slug = "another-shop" if MODE == "other" else "prodigy-commerce"
            return self._send(200, '<html><script>var settings = {"nonce":"6d4c67a31d","filter_nonce":"802deeb4fe",'
                                   '"plugin_directory_name":"%s"};</script></html>' % slug)
        if path == "/wp-content/plugins/prodigy-commerce/README.txt" and MODE != "other":
            ver = "3.3.1" if MODE == "patched" else "3.3.0"
            return self._send(200, "=== Prodigy Commerce ===\nStable tag: %s\n" % ver, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self._body())
        if (self.path != "/wp-admin/admin-ajax.php" or form.get("action") != ["prodigy-render-my-account-widget"]
                or form.get("nonce") != ["6d4c67a31d"] or MODE == "other"):
            return self._send(400, "0")
        name = form.get("parameters[template_name]", [""])[0]
        html = "<div class=\"prodigy-account__block\"></div>"
        if MODE == "vuln" and name.endswith("../etc/passwd"):
            html = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        # wp_send_json_success escapes slashes
        self._send(200, json.dumps({"success": True, "data": {"html": html}}, separators=(",", ":")).replace("/", "\\/"),
                   "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
