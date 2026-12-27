#!/usr/bin/env python3
"""Mock of WordPress with Awesome Support (CVE-2024-30539).

AS_MODE: vuln (6.1.7), patched (6.1.8, editor refused), noajax (6.1.7, admin-ajax blocked),
hardened (6.1.7 readme, editor refused), inactive (6.1.7 files, plugin deactivated), other (another plugin). AS_PREFIX: install directory.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("AS_MODE", "patched")
PREFIX = os.environ.get("AS_PREFIX", "")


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
        if self.path == PREFIX + "/wp-content/plugins/awesome-support/readme.txt":
            name = "Another Product" if MODE == "other" else "Awesome Support - WordPress HelpDesk & Support Plugin"
            ver = "6.1.8" if MODE == "patched" else "6.1.7"
            self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s\n* notes\n" % (name, ver, ver), "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or form.get("action") != ["wp_editor_ajax"]:
            self._send(400, "0")
        elif MODE == "inactive":
            self._send(400, "0")
        elif MODE == "noajax":
            self._send(403, "Forbidden")
        elif MODE in ("patched", "hardened"):
            self._send(200, "<pre>Array\n(\n    [message] => You don't have access to perform this action.\n)\n</pre>")
        else:
            i = form.get("editor_id", [""])[0]
            t = form.get("editor_content", [""])[0]
            self._send(200, '<div id="wp-%s-wrap" class="wp-core-ui wp-editor-wrap html-active">'
                       '<textarea class="wp-editor-area" name="%s" id="%s"><p>%s</p>\n</textarea></div>\n'
                       '<script>tinyMCEPreInit.mceInit = jQuery.extend( tinyMCEPreInit.mceInit, {});</script>' % (i, i, i, t))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
