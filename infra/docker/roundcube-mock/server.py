#!/usr/bin/env python3
# Roundcube Webmail login page mock — consumers: roundcube/CVE-2023-43770,
# roundcube/CVE-2025-49113 (version checks).
#
# Real format (checked on roundcube/roundcubemail:<ver>-apache, #2612): Roundcube
# 1.4+ puts its version in the login page's JS env as a 5-digit JSON number,
#   rcmail.set_env({"task":"login",...,"rcversion":10603,...});
# = major*10000 + minor*100 + patch (rcmail_output_html.php). 1.0–1.3 expose no
# version in pages; their tarball ships a CHANGELOG starting
#   "CHANGELOG Roundcube Webmail\n===========================\n\nRELEASE 1.3.10"
# (the stock .htaccess 403s it on Apache, nginx installs serve it).
#
# ROUNDCUBE_MODE:
#   vuln     1.6.2   (both CVEs)               → finding
#   patched  1.6.11  (fixed for both)          → clean
# ROUNDCUBE_VERSION overrides the version (e.g. 1.6.10, 1.5.3, 1.3.10).
# Versions below 1.4 serve no rcversion and the CHANGELOG instead.
# ROUNDCUBE_BASE serves the install under a sub-directory (e.g. /roundcube).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ROUNDCUBE_MODE", "patched")
VERSION = os.environ.get("ROUNDCUBE_VERSION") or ("1.6.2" if MODE == "vuln" else "1.6.11")
BASE = os.environ.get("ROUNDCUBE_BASE", "").rstrip("/")

_parts = [int(p) for p in VERSION.split(".")] + [0, 0]
MAJOR, MINOR, PATCH = _parts[0], _parts[1], _parts[2]
HAS_RCVERSION = (MAJOR, MINOR) >= (1, 4)
RCVERSION = MAJOR * 10000 + MINOR * 100 + PATCH

if HAS_RCVERSION:
    ENV_JS = (
        'var rcmail = new rcube_webmail();\n'
        'rcmail.set_env({"task":"login","standard_windows":false,"locale":"en_US",'
        '"devel_mode":null,"rcversion":%d,"cookie_domain":"","cookie_path":"/",'
        '"cookie_secure":false,"skin":"elastic","refresh_interval":60,'
        '"session_lifetime":600,"action":"","comm_path":"%s/?_task=login",'
        '"request_token":"zvCi4l6OOJtczk7UYjYxvcd3OTtoi6t5"});\n' % (RCVERSION, BASE)
    )
else:
    ENV_JS = (
        'var rcmail = new rcube_webmail();\n'
        'rcmail.set_env({"task":"login","x_frame_options":"sameorigin",'
        '"standard_windows":false,"cookie_domain":"","cookie_path":"/",'
        '"cookie_secure":false,"skin":"larry","refresh_interval":60,'
        '"session_lifetime":600,"action":"","comm_path":"./?_task=login",'
        '"request_token":"zvCi4l6OOJtczk7UYjYxvcd3OTtoi6t5"});\n'
    )

LOGIN_HTML = (
    '<!DOCTYPE html>\n<html lang="en">\n<head>\n'
    '<meta http-equiv="content-type" content="text/html; charset=UTF-8">'
    '<title>Roundcube Webmail :: Welcome to Roundcube Webmail</title>\n'
    '<script src="program/js/app.min.js?s=1694765308"></script><script>\n'
    + ENV_JS +
    '</script>\n</head>\n<body>\n<form name="login" method="post" '
    'action="./?_task=login"><input type="hidden" name="_task" value="login">'
    '</form>\n</body>\n</html>\n'
)

CHANGELOG = (
    "CHANGELOG Roundcube Webmail\n===========================\n\n"
    "RELEASE %s\n-------------\n- Fix XSS issue in handling of a style tag\n" % VERSION
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.partition("?")[0]
        if path in (BASE + "/", BASE + "/index.php"):
            self._send(200, LOGIN_HTML)
        elif path == BASE + "/CHANGELOG" and not HAS_RCVERSION:
            self._send(200, CHANGELOG, "text/plain")
        elif path == BASE + "/CHANGELOG":
            self._send(403, "Forbidden", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
