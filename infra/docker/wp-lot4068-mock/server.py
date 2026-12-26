#!/usr/bin/env python3
"""WordPress plugin mock for the CVE-2024-9634, -37099, -9707 and -9796 feeds.

WP_PRODUCT  give | hunk | wpas
WP_VARIANT  a plugin version: its endpoint behaves like that release and readme.txt announces it
            readme-<version>  only readme.txt answers (endpoint unreachable)
            backport (give)   readme says 3.16.3 but every field is filtered
            plain (hunk)      1.8.4 without the /wp-json/ permalink
            catchall          every request gets the same 200 reply echoing the request target
            other             another plugin's readme.txt, no endpoint
WP_PREFIX   directory WordPress lives under (default "")
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("WP_PRODUCT", "give")
VARIANT = os.environ.get("WP_VARIANT", "other")
PREFIX = os.environ.get("WP_PREFIX", "")
SLUG, TITLE = {
    "give": ("give", "GiveWP - Donation Plugin and Fundraising Platform"),
    "hunk": ("hunk-companion", "Hunk Companion"),
    "wpas": ("wp-advanced-search", "WordPress WP-Advanced-Search"),
}[PRODUCT]
NONCE = "0a1b2c3d4e"
LIVE = not VARIANT.startswith("readme-") and VARIANT not in ("other", "catchall")
VERSION = VARIANT.removeprefix("readme-")
if VARIANT == "backport":
    VERSION = "3.16.3"
if VARIANT == "plain":
    VERSION = "1.8.4"


def ver(v):
    return tuple(int(x) for x in v.split(".") if x.isdigit())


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

    def _give(self, form):
        action = form.get("action")
        if action == "give_donation_form_nonce":
            return self._send(200, '{"success":true,"data":"%s"}' % NONCE, "application/json")
        if action != "give_process_donation" or form.get("give-form-hash") != NONCE:
            return self._send(400, "0")
        filtered = {"give_first"}
        if VARIANT == "backport" or ver(VERSION) >= (3, 16, 4):
            filtered |= {"give_title", "give_company_name"}
        elif ver(VERSION) >= (3, 14, 2):
            filtered.add("give_title")
        errors = ["invalid_email", "email_empty"]
        if any(form.get(f, "").startswith("a:") for f in filtered):
            errors.append("invalid_serialized_fields")
        self._send(200, "".join('<div id="give_error_%s">Error</div>' % e for e in errors))

    def _rest(self, route):
        if route != "themehunk-import" or ver(VERSION) == (1, 8, 5):
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        if ver(VERSION) >= (1, 9, 0):
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
        self._send(200, r'"\"http:\\\/\\\/wp.example\""', "application/json")

    def handle_request(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, r'"\"http:\\\/\\\/x\"" <div id="give_error_x"></div> {"success":true,"data":"%s"} %s' % (NONCE, unquote(self.path)))
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            title, version = ("Another Plugin", "1.0") if VARIANT == "other" else (TITLE, VERSION)
            return self._send(200, "=== %s ===\nContributors: noctis\nStable tag: %s\n\n== Description ==\n" % (title, version), "text/plain")
        if not LIVE:
            return self._send(404, "Not found")
        if PRODUCT == "give" and path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            return self._give(form)
        if PRODUCT == "hunk" and self.command == "POST":
            if VARIANT != "plain" and path.startswith("/wp-json/hc/v1/"):
                return self._rest(path.rsplit("/", 1)[1])
            route = parse_qs(url.query).get("rest_route", [""])[0]
            if path == "/" and route.startswith("/hc/v1/"):
                return self._rest(route.rsplit("/", 1)[1])
        if PRODUCT == "wpas" and ver(VERSION) < (3, 3, 9, 2) and path.endswith("/class.inc/autocompletion/autocompletion-PHP5.5.php"):
            table = parse_qs(url.query).get("t", [""])[0]
            m = re.fullmatch(r"\(SELECT CONCAT\(0x6e63,(\d+)\*(\d+)\) AS w, 1 AS idindex\) AS n", table)
            return self._send(200, "nc%d\n" % (int(m[1]) * int(m[2])) if m else "")
        self._send(404, "Not found")

    do_GET = handle_request
    do_POST = handle_request


if __name__ == "__main__":
    serve(Handler, HTTPServer)
