#!/usr/bin/env python3
# Plugin readmes read by the CVE-2024-52482/52483/52484/53733/53735 version tests.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("LOT5114_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "autopilot")

PLUGINS = {
    'autopilot': {'files': 'README.txt', 'head': '=== Ortto ===', 'extra': 'Contributors: rafalautopilot', 'vuln': '1.0.19', 'fixed': '1.0.21', 'label': 'Ortto'},
    'leanpress': {'files': 'README.txt', 'head': '=== LeanPress ===', 'extra': 'Contributors: ibenic', 'vuln': '1.0', 'fixed': '1.0.1', 'label': 'LeanPress'},
    'wc-recently-viewed-products': {'files': 'readme.txt', 'head': '=== Wc Recently viewed products ===', 'extra': 'Contributors: deepintowp', 'vuln': 'trunk', 'fixed': '1.0.2', 'label': 'Wc Recently viewed products'},
    'fence-url': {'files': 'readme.txt', 'head': '=== Fence URL wp-login.php ===', 'extra': 'Contributors:      Rohit Harsh', 'vuln': '2.5.5', 'fixed': '2.6.0', 'label': 'Fence URL'},
    'iphone-webclip-manager': {'files': 'readme.txt', 'head': '=== Plugin Name ===', 'extra': 'Contributors: corourke', 'vuln': None, 'fixed': '0.6', 'label': 'iPhone Webclip Manager'},
}


def readme(plugin):
    version = plugin["vuln"] if VULN_MODE else plugin["fixed"]
    lines = [plugin["head"], plugin["extra"], "Requires at least: 4.0"]
    if version is not None:
        lines.append("Stable tag: " + version)
    lines += ["", "== Description ==", "", plugin["label"] + " for WordPress.", ""]
    return "\n".join(lines)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        plugin = PLUGINS.get(PRODUCT)
        if plugin and self.path == "/wp-content/plugins/%s/%s" % (PRODUCT, plugin["files"]):
            self._send(200, readme(plugin))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
