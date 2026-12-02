#!/usr/bin/env python3
"""Icinga Web 2 mock — /lib/<library>/<path> static asset route (CVE-2022-24716).

Emulates library/Icinga/Web/Controller/StaticController.php under the /icingaweb2
alias of the distribution packages, over a small in-memory filesystem:

  vuln            2.9.0 – 2.9.5: file = asset_root + "/" + raw request path, no
                  containment check; icinga-php-thirdparty has no asset directory
                  (empty asset root), so /lib/icinga/icinga-php-thirdparty/etc/passwd
                  reads /etc/passwd.
  vuln_traversal  same unchecked join, but every library has an asset directory:
                  only the "../" traversal (the OpenVAS composer.json probe) works.
  patched         2.9.6: 404 on an empty asset root, realpath containment check.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("ICINGAWEB2_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_traversal")
BASE_URL = "/icingaweb2"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)
IPL_COMPOSER = (
    '{\n    "name": "icinga/icinga-php-library",\n    "type": "project",\n'
    '    "description": "Icinga Web 2 - bundled Icinga PHP libraries",\n'
    '    "homepage": "https://github.com/Icinga/icinga-php-library"\n}\n'
)
VENDOR_COMPOSER = (
    '{\n    "name": "icinga/icinga-php-thirdparty",\n    "type": "project",\n'
    '    "description": "Icinga Web 2 - Bundle for all 3rd party PHP libraries",\n'
    '    "homepage": "https://github.com/Icinga/icinga-php-thirdparty"\n}\n'
)

FILES = {
    "/etc/passwd": (PASSWD, "text/plain;charset=UTF-8"),
    "/usr/share/icinga-php/ipl/composer.json": (IPL_COMPOSER, "text/plain;charset=UTF-8"),
    "/usr/share/icinga-php/vendor/composer.json": (VENDOR_COMPOSER, "text/plain;charset=UTF-8"),
    "/usr/share/icinga-php/ipl/asset/static/img/icinga-logo.svg": ("<svg/>", "image/svg+xml"),
    "/usr/share/icinga-php/vendor/asset/static/js/thirdparty.js": ("/* js */", "application/javascript"),
}

ASSET_ROOTS = {
    "icinga/icinga-php-library": "/usr/share/icinga-php/ipl/asset/static",
    # The real thirdparty bundle has no static asset directory (empty root), in
    # 2.9.5 and 2.9.6 alike; only vuln_traversal models an install where it has one.
    "icinga/icinga-php-thirdparty": "/usr/share/icinga-php/vendor/asset/static" if MODE == "vuln_traversal" else "",
}

NOT_FOUND = "<!DOCTYPE html>\n<html><head><title>Icinga Web</title></head><body><h1>Page not found</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self):
        self._send(404, NOT_FOUND, "text/html; charset=UTF-8")

    def _static(self, asset_path):
        library = None
        for name in ASSET_ROOTS:
            if asset_path.startswith(name):
                library = name
                asset_path = asset_path[len(name):].lstrip("/")
                break
        if library is None:
            return self._not_found()
        root = ASSET_ROOTS[library]
        if VULN_MODE:
            # unchecked join — the file system resolves "../" on open()
            resolved = posixpath.normpath(root + "/" + asset_path)
        else:
            if not root:
                return self._not_found()
            resolved = posixpath.normpath(root + "/" + asset_path)
            if not resolved.startswith(root + "/"):
                return self._not_found()
        entry = FILES.get(resolved)
        if entry is None:
            return self._not_found()
        self._send(200, entry[0], entry[1])

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        lib = BASE_URL + "/lib/"
        if path.startswith(lib):
            return self._static(path[len(lib):].lstrip("/"))
        if path in (BASE_URL, BASE_URL + "/", BASE_URL + "/authentication/login"):
            return self._send(200, "<html><head><title>Icinga Web 2 Login</title></head><body>Icinga Web 2</body></html>", "text/html; charset=UTF-8")
        self._not_found()



if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
