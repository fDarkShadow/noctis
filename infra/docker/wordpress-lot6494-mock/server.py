#!/usr/bin/env python3
"""WordPress mock for CVE-2025-31071 / 31386 / 31469 / 31533 / 31618.

LOT_MODE: vuln, patched (fixed releases, actions refused), blocked (vulnerable releases, admin-ajax.php answers
403: version branch only), absent (nothing installed), catchall (no plugin, every ajax action answers like the
vulnerable handlers).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
OLD = MODE in ("vuln", "blocked")
P = "/wp-content/plugins/"


def readme(title, version):
    return "=== %s ===\nContributors: x\nStable tag: %s\n" % (title, version)


# Clear Sucuri Cache has no fixed release: the patched site does not carry it any more.
FILES = {
    "/wp-content/themes/hotstar/style.css": "/*\nTheme Name: HotStar\nVersion: %s\n*/\n" % ("1.4" if OLD else "1.5"),
    P + "simplepress/readme.txt": readme("Simple:Press Forum", "6.11.4" if OLD else "6.11.6"),
    P + "connector-civicrm-mcrestface/readme.txt": readme("Connector to CiviCRM with CiviMcRestFace", "1.0.10" if OLD else "1.0.11"),
    P + "gf-salesmate-add-on/readme.txt": readme("Salesmate Add-On for Gravity Forms", "2.0" if OLD else "2.0.4"),
}
if OLD:
    FILES[P + "clear-sucuri-cache/Readme.txt"] = readme("Clear Sucuri Cache", "1.4")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE not in ("absent", "catchall") and path in FILES:
            return self._send(200, FILES[path], "text/plain")
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        action = form.get("action", [""])[0]
        if MODE == "catchall":
            return self._send(200, '{"success":true,"msg":"OK"}' if "sucuri" in action else "4")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        if MODE != "absent" and action == "process_retry":
            return self._send(200, "4" if OLD else "Permission denied")
        if OLD and action == "clear_sucuri_cache" and form.get("rel") == ["file"]:
            # wp_remote_get failed: the plugin encodes its result twice
            return self._send(200, '"{\\"success\\":false,\\"msg\\":\\"cURL error 28\\"}"')
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
