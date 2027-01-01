#!/usr/bin/env python3
"""phpinfo files shipped by four WordPress plugins (CVE-2025-2840, 2841, 2880, 2881).

MODE=vuln serves them (404 when patched). PREFIX installs WordPress in a folder, CATCHALL=1 answers every path with a
phpinfo page, PLAIN=1 serves a phpinfo page without the Cart66 / Developer Toolbar markup."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PREFIX = os.environ.get("PREFIX", "")
CATCHALL = os.environ.get("CATCHALL") == "1"
PLAIN = os.environ.get("PLAIN") == "1"

INFO = ('<h1 class="p">PHP Version 8.1.2</h1><table><tr><td class="e">Configuration File (php.ini) Path </td>'
        '<td class="v">/etc/php </td></tr></table><h2>PHP License</h2>')
PAGE = "<!DOCTYPE html><html><head><title>PHP 8.1.2 - phpinfo()</title></head><body>" + INFO + "</body></html>"
CARD = '<div class="card"><table><tr><th>TLS Version</th><td>TLS 1.3</td></tr></table></div><div class="card">' + INFO + "</div>"
TOOLBAR = '<style>#phpinfo {}</style><div id="phpinfo">' + INFO + "</div>"
P = "/wp-content/plugins/"
FILES = {
    P + "dap-to-autoresponders-daar/infusionsoft_src/phpinfo.php": PAGE,
    P + "cart66-cloud/views/admin/html-system-info.php": CARD,
    P + "yame-linkinbio/vendor/phpfastcache/phpfastcache/examples/phpinfo.php": PAGE,
    P + "developer-toolbar/views/phpinfo.php": TOOLBAR,
}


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
        path = self.path[len(PREFIX):] if self.path.startswith(PREFIX + "/") else None
        if CATCHALL:
            self._send(200, CARD + TOOLBAR + PAGE)
        elif VULN and path in FILES:
            self._send(200, PAGE if PLAIN else FILES[path])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
