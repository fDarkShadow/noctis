#!/usr/bin/env python3
# Mock of five WordPress plugins with cross-site scripting flaws: BP Profile Search (CVE-2024-22293), FV Player
# (CVE-2024-22299), Email Subscribers (CVE-2024-22300), WP-Lister Lite for eBay (CVE-2024-22307) and Simply Schedule
# Appointments (CVE-2024-22311). MOCK_PRODUCT picks one, MOCK_MODE: vuln, patched, other (another plugin's readme),
# oldtitle (old FV Player readme title), nodebug (BP Profile Search: vulnerable release, debug output absent), echo (page printing the raw query).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "bps")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PLUGINS = {
    "bps": ("bp-profile-search", "BP Profile Search", "5.5", "5.6"),
    "fv": ("fv-wordpress-flowplayer", "FV Flowplayer Video Player", "7.5.41.7212", "7.5.43.7212"),
    "es": ("email-subscribers", "Icegram Express – Email Marketing, Newsletters", "5.7.11", "5.7.12"),
    "wpl": ("wp-lister-for-ebay", "WP-Lister Lite for eBay", "3.5.7", "3.5.8"),
    "ssa": ("simply-schedule-appointments", "Appointment Booking Calendar — Simply Schedule Appointments", "1.6.6.20",
            "1.6.6.24"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = FIXED_VERSION if MODE in ("patched", "echo") else VULN_VERSION


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* First release\n"
    # FV Player ships "Stable tag: trunk": the version is only in the changelog headings.
    tag = "trunk" if PRODUCT == "fv" else VERSION
    title = "FV Wordpress Flowplayer" if MODE == "oldtitle" else TITLE
    return f"=== {title} ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {VERSION} - 2024/01/02 =\n* Changes\n"


def debug_block(query):
    values = parse_qs(query, keep_blank_values=True)
    if PRODUCT != "bps" or MODE in ("other", "nodebug", "echo") or "bps_debug" not in values or "bps_form" not in values:
        return ""
    form = values["bps_form"][0]
    if MODE == "patched":
        number = re.match(r"\s*(\d+)", form)
        form = number.group(1) if number else "0"
    return f"<!--\ntype form, {form}\nrequest Array\n(\n)\n-->\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{SLUG}/readme.txt":
            return self._send(200, readme(), "text/plain")
        if path == "/":
            echo = f"<p>{unquote(url.query)}</p>" if MODE == "echo" else ""
            return self._send(200, debug_block(url.query) + "<!DOCTYPE html><html><body>Home" + echo + "</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
