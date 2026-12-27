#!/usr/bin/env python3
"""WordPress mock for CVE-2024-25591 (WP Editor), -25595 (Defender Security), -25903 (Frontend File
Manager), -25923 (Community by PeepSo) and -25933 (PeproDev Ultimate Invoice).

PRODUCT selects the plugin ("other": none of them), LOT_MODE vuln|patched the release. NO_PROOF=1 keeps a
vulnerable release without the exposed file or export; OLD_TITLE=1 serves the readme title of early
PeepSo releases; CATCH_ALL=1 answers the proof to any address.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "other")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
NO_PROOF = os.environ.get("NO_PROOF") == "1"
CATCH_ALL = os.environ.get("CATCH_ALL") == "1"

# product: (slug, readme title, vulnerable release, fixed release)
PLUGINS = {
    "wp-editor": ("wp-editor", "WP Editor", "1.2.7", "1.2.8"),
    "defender": ("defender-security", "Defender Security - Malware Scanner, Login Security & Firewall", "4.4.1", "4.4.2"),
    "ffm": ("nmedia-user-file-uploader", "Frontend File Manager Plugin", "22.7", "22.8"),
    "peepso": ("peepso-core", "Community by PeepSo - Social Network, Membership, Registration, User Profiles", "6.2.7.0", "6.2.7.1"),
    "pepro": ("pepro-ultimate-invoice", "PeproDev Ultimate Invoice", "1.9.7", "1.9.8"),
}
EXPORT = ('<!DOCTYPE html><html><head><title>Export as PHP Script</title></head><body><div class="log5"><code>'
          '<span style="color: #DD0000">"puiw_show_order_date" </span></code></div></body></html>')
LISTING = ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><html><head>'
           '<title>Index of /wp-content/uploads/user_uploads</title></head><body><h1>Index of</h1></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if CATCH_ALL:
            if PRODUCT == "pepro" and not path.endswith("readme.txt"):
                return self._send(200, EXPORT)
            if PRODUCT == "ffm" and path.startswith("/wp-content/uploads/"):
                return self._send(200, LISTING)
            if path.endswith((".log", ".txt")) and not path.endswith("readme.txt"):
                return self._send(200, "", "text/plain")
        if PRODUCT not in PLUGINS:
            return self._send(200, "<html><title>Site</title></html>") if path == "/" else self._send(404, "Not found")
        slug, title, old, new = PLUGINS[PRODUCT]
        version = old if VULN else new
        if os.environ.get("OLD_TITLE") == "1":
            title = "PeepSo - User Profile and Social Networking Plugin"
        proof = VULN and not NO_PROOF
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            if PRODUCT == "peepso":
                tail = "Stable tag: trunk\n\n== Changelog ==\n\n= See the full changelog =\n"
            else:
                tail = f"Stable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Release\n"
            return self._send(200, f"=== {title} ===\n{tail}", "text/plain")
        if PRODUCT == "wp-editor" and path == "/wp-content/plugins/wp-editor/log.txt" and proof:
            return self._send(200, "", "text/plain")
        if PRODUCT == "peepso":
            if path == "/wp-content/peepso/peepso.log" and proof:
                return self._send(200, "", "text/plain")
            if path == "/members/":
                return self._send(200, f"<link href='/wp-content/plugins/peepso-core/templates/css/template.css?ver={version}'>")
        if PRODUCT == "ffm" and path == "/wp-content/uploads/user_uploads/":
            return self._send(200, LISTING) if proof else self._send(403, "Forbidden")
        if path == "/":
            if PRODUCT == "pepro" and query == "ultimate-invoice-get" and proof:
                return self._send(500, EXPORT)
            return self._send(200, "<html><title>Site</title></html>")
        return self._send(404, "Not found")

    do_HEAD = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
