#!/usr/bin/env python3
"""Integrate Google Drive mock (CVE-2025-12139).

IGD_MODE:
  vuln           / 1.5.3: a page's script settings carry the connected accounts
  vuln_empty     / 1.5.3 with no account connected (accounts is an empty list)
  vuln_sub       / like vuln, on a page only reachable through a link
  version        / 1.5.3 readme, no page loads the plugin script
  vuln_preview   / 1.5.6: the accounts appear only when the page is asked with elementor-preview
  preview_empty  / 1.5.6 with no account connected (reported from the readme only)
  patched        / 1.5.7: the script settings have no accounts field
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IGD_MODE", "patched")
PLUGIN = "/wp-content/plugins/integrate-google-drive"
README = "=== File Manager for Google Drive - Integrate Google Drive with WordPress ===\nStable tag: %s\n"


def settings(preview=False):
    base = '"isAdmin":"","pluginUrl":"http:\\/\\/site\\/wp-content\\/plugins\\/integrate-google-drive","nonce":"0a1b2c3d4e"'
    if MODE.startswith("vuln") and MODE != "vuln_preview":
        accounts = "W10=" if MODE == "vuln_empty" else "eyIxIjp7ImlkIjoiMSIsImVtYWlsIjoibGFiQGV4YW1wbGUuY29tIn19"
        base += ',"accounts":"%s","activeAccount":"W10="' % accounts
    if preview and MODE == "vuln_preview":
        base += ',"accounts":{"111":{"id":"111","name":"","email":""}}'
    elif preview and MODE == "preview_empty":
        base += ',"accounts":[]'
    return "<script>var igd = {" + base + ',"settings":{}};</script>'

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
        path = self.path.split("?")[0]
        if path == PLUGIN + "/readme.txt":
            self._send(200, README % {"patched": "1.5.7", "vuln_preview": "1.5.6", "preview_empty": "1.5.6"}.get(MODE, "1.5.3"), "text/plain")
        elif path == "/":
            body = '<html><a href="/files/">Files</a>'
            if MODE in ("vuln", "vuln_empty", "patched", "vuln_preview", "preview_empty"):
                body += settings("elementor-preview=" in self.path)
            self._send(200, body + "</html>")
        elif path == "/files/" and MODE == "vuln_sub":
            self._send(200, "<html>" + settings() + "</html>")
        elif path == "/files/":
            self._send(200, "<html>files</html>")
        else:
            self._send(404, "not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
