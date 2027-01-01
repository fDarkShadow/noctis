#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LAB_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LAB_PRODUCT", "dll")
VARIANT = os.environ.get("LAB_VARIANT", "")

TABLE = '{"draw":7,"recordsTotal":1,"recordsFiltered":1,"data":[{"{id}":5}]}'
PORTS = '{"byId":[],"byPath":[],"byOpenPlotter":[],"serialports":[{"path":"/dev/ttyUSB0"}]}'
DENIED = "You do not have permission to view this resource, <a href='/admin/#/login'>Please Login</a>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _readme(self, slug, title, version):
        if urlsplit(self.path).path == "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        self._send(404, "Not found")

    def _signalk(self):
        path = urlsplit(self.path).path
        version = "2.18.0" if VULN else "2.19.0"
        if path == "/signalk":
            server = "other-server" if VARIANT == "other" else "signalk-server-node"
            return self._send(200, '{"endpoints":{"v1":{"version":"%s"}},"server":{"id":"%s","version":"%s"}}'
                              % (version, server, version), "application/json")
        if path == "/skServer/loginStatus":
            secured = "false" if VARIANT == "nosecurity" else "true"
            return self._send(200, '{"status":"notLoggedIn","authenticationRequired":%s}' % secured,
                              "application/json")
        if path == "/skServer/serialports":
            if VARIANT == "proxy":
                return self._send(404, "Not found")
            if VULN or VARIANT == "nosecurity":
                return self._send(200, PORTS, "application/json")
            return self._send(401, DENIED, "text/plain")
        self._send(404, "Not found")

    def do_GET(self):
        if VARIANT == "catchall":
            return self._send(200, TABLE if PRODUCT == "dll" else PORTS, "application/json")
        if PRODUCT == "signalk":
            return self._signalk()
        if VARIANT == "other":
            return self._readme("another-plugin", "Another Plugin", "1.0.0")
        if PRODUCT == "h5p":
            return self._readme("h5p", "Interactive Content \u2013 H5P", "1.16.1" if VULN else "1.16.2")
        # An emptied library keeps the release check only; "stale" is fixed code with an old readme.
        version = "1.1.7" if VULN or VARIANT == "stale" else "1.2.0"
        self._readme("document-library-lite", "Document Library Lite", version)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if VARIANT == "catchall":
            return self._send(200, TABLE, "application/json")
        if (PRODUCT != "dll" or VARIANT == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php"
                or form.get("action") != ["dll_load_posts"]):
            return self._send(400, "0")
        if not VULN:
            return self._send(403, '{"success":false,"data":{"message":"Security check failed"}}',
                              "application/json")
        if VARIANT == "empty":
            return self._send(200, '""', "application/json")
        draw = form.get("draw", ["1"])[0]
        table = TABLE
        # A site with lazy loading on drops the key braces unless the request turns it off.
        if VARIANT == "lazy" and form.get("args[lazy_load]") != ["false"]:
            table = TABLE.replace("{id}", "id")
        self._send(200, table.replace('"draw":7', '"draw":%d' % int(draw)), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
