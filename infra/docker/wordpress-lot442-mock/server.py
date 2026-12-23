#!/usr/bin/env python3
"""WordPress mock for RegistrationMagic (CVE-2026-82225), Tickera (CVE-2026-82226) and Fluent Forms Pro (CVE-2026-81296).

LOT_MODE vuln|patched, LOT_PRODUCT registrationmagic|tickera|fluentformpro, LOT_PREFIX install directory.
LOT_VARIANT: other (another plugin's readme), translated (registrationmagic: localised messages, version only),
assets (fluentformpro: no readme, version from home page assets), libs (only bundled libraries on the home page).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
PREFIX = os.environ.get("LOT_PREFIX", "").rstrip("/")
VARIANT = os.environ.get("LOT_VARIANT", "")

PLUGINS = {
    "registrationmagic": ("custom-registration-form-builder-with-submission-manager",
                          "RegistrationMagic - Custom Registration Forms, User Registration, Payment, and User Login",
                          "6.0.9.8", "6.0.9.9"),
    "tickera": ("tickera-event-ticketing-system", "Tickera - Sell Tickets & Manage Events", "3.6.0.2", "3.6.0.3"),
    "fluentformpro": ("fluentformpro", "Fluent Forms Pro Add On Pack", "6.2.12", "6.2.13"),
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

    def _path(self):
        path = urlsplit(self.path).path
        if not path.startswith(PREFIX + "/"):
            return None
        return path[len(PREFIX):]

    def do_GET(self):
        path = self._path()
        if path is None or PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, bad, good = PLUGINS[PRODUCT]
        version = bad if VULN else good
        if path == "/":
            base = PREFIX + "/wp-content/plugins/" + slug + "/public/"
            assets = [base + "libs/intl-tel-input/js/intlTelInput.min.js?ver=4.0.0"]
            if VARIANT == "assets":
                assets.append(base + "js/paymentHandler.js?ver=" + version)
            if VARIANT in ("assets", "libs"):
                tags = "".join('<script src="%s"></script>' % a for a in assets)
                return self._send(200, "<html><head>%s</head><body></body></html>" % tags)
            return self._send(200, "<html><head><title>Site</title></head></html>")
        if VARIANT not in ("assets", "libs") and path == "/wp-content/plugins/%s/readme.txt" % slug:
            name = "Another Plugin" if VARIANT == "other" else title
            return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n" % (name, version), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if (self._path() == "/wp-admin/admin-ajax.php" and PRODUCT == "registrationmagic" and VARIANT != "other"
                and form.get("action") == ["rm_login_social_user"] and form.get("type") == ["facebook"]):
            message = "Request denied" if VULN else "Invalid Facebook token"
            if VARIANT == "translated":
                message = "Demande refusee"
            return self._send(200, '{"code":"denied","msg":"%s"}' % message)
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
