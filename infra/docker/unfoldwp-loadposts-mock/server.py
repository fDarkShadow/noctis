#!/usr/bin/env python3
"""WordPress with one of the unfoldwp themes (CVE-2025-49277 to 49281) and its load-more AJAX action.

THEME: theme slug. MODE: vuln, patched (template allow-list) or catchall (any template returns the OPML).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

THEME = os.environ.get("THEME", "blogprise")
MODE = os.environ.get("MODE", "patched")
NONCE = "8bc2530586"
STYLES = "/var/www/html/wp-content/themes/%s/template-parts/archive/styles" % THEME
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>\n\t\tLinks for lab\t\t</title>\n'
        '\t</head>\n\t<body>\n</body>\n</opml>\n')
ALLOWED = ["archive_style_%d" % i for i in range(1, 10)]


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
        if self.path != "/":
            return self._send(404, "Not found")
        var = THEME.capitalize() + "Vars"
        self._send(200, '<html><head></head><body><script id="%s-script-js-extra">\nvar %s = '
                        '{"load_post_nonce":"%s","ajaxurl":"\\/wp-admin\\/admin-ajax.php","query_vars":"{}"};\n'
                        '</script></body></html>' % (THEME, var, NONCE))

    def _json(self, data):
        body = json.dumps(data, separators=(",", ":")).replace("/", "\\/")
        self._send(200, body, "application/json; charset=UTF-8")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        field = lambda n: form.get(n, [""])[0]
        if self.path != "/wp-admin/admin-ajax.php" or field("action") != THEME + "_load_posts":
            return self._send(400, "0")
        if field("load_post_nonce") != NONCE:
            return self._send(403, "-1")
        template = field("template")
        if MODE == "catchall":
            return self._json({"success": True, "data": {"content": [OPML]}})
        if MODE != "vuln" and template not in ALLOWED:
            return self._json({"success": False, "data": [{"code": 500, "message": "Template Not Found"}]})
        path = os.path.normpath(os.path.join(STYLES, template + ".php"))
        content = OPML if path == "/var/www/html/wp-links-opml.php" else ""
        self._json({"success": True, "data": {"content": [content]}})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
