#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2024-13836 (WP Login Control), -13862 (S3Bubble), -13863 (Stylish Google
# Sheet Reader), -13864 (Countdown Timer, timer-countdown) and -13874 (Feedify). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product), escaped (affected release, value escaped), noreadme (flaw
# present, readme blocked), noactive (affected release, plugin PHP files blocked), echo (every path prints the
# request raw, plugin absent).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "wp-login-control")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

S3 = "s3bubble-amazon-web-services-oembed-media-streaming-support"
PLUGINS = "/wp-content/plugins/"
PRODUCTS = {
    # MOCK_PRODUCT: (folder, readme title, affected version, later version)
    "wp-login-control": ("wp-login-control", "WP Login Control", "2.0.0", "2.0.1"),
    "s3bubble": (S3, "S3Bubble Media Streaming (AWS|Elementor|YouTube|Vimeo Functionality)", "8.0", "8.1"),
    "stylish-google-sheet-reader": ("stylish-google-sheet-reader", "Stylish Google Sheet Reader 4.0 - Embed", "4.0", "4.1"),
    "timer-countdown": ("timer-countdown", "Countdown Timer", "1.0", "1.1"),
    "push-notification-by-feedify": ("push-notification-by-feedify", "Feedify - Web Push Notifications", "2.4.5", "2.4.6"),
}
FOLDER, TITLE, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION
README = f"{PLUGINS}{FOLDER}/readme.txt"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    # WP Login Control and Countdown Timer name no version in their Stable tag.
    tag = "trunk" if PRODUCT in ("wp-login-control", "timer-countdown") else VERSION
    who = "Contributors: yaidier\n" if PRODUCT == "timer-countdown" else ""
    return f"\ufeff=== {TITLE} ===\n{who}Stable tag: {tag}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


def page(path, query):
    """The plugin file that reflects, or None when this release has no such file."""
    name = {"s3bubble": "code", "stylish-google-sheet-reader": "lim", "timer-countdown": "buscar",
            "push-notification-by-feedify": "email"}.get(PRODUCT)
    if name is None:
        return None
    raw = query.get(name, [""])[0]
    safe = html.escape(raw) if MODE == "escaped" or PATCHED_IMAGE else None
    # WordPress adds a backslash before quotes once it is loaded.
    slashed = raw.replace('"', '\\"')
    if PRODUCT == "s3bubble":
        direct = path == f"{PLUGINS}{S3}/includes/amp-iframe.php"
        # The plugin serves /s3frame only when that is the whole request path: never in a subdirectory.
        if not (direct or (path == "/s3frame" and not PREFIX)):
            return None
        value = safe if safe is not None else (raw if direct else slashed)
        return (200 if direct else 404), ("<!DOCTYPE html><link id='s3bubble-hosted-cdn-css' />"
                                          f'<div class="s3bubble" data-code="{value}"></div>')
    if PRODUCT == "stylish-google-sheet-reader":
        if path != f"{PLUGINS}{FOLDER}/Pages/intro.php":
            return None
        if safe is not None:
            # The re-released 4.0 file escapes with a WordPress function: a direct request stops on a fatal error.
            return 200, '<div class="sgsr-main sgsr-card create-card demo-page">\nFatal error: esc_attr()'
        return 200, f'<div class="sgsr-main sgsr-card create-card demo-page">\n<div calc-limit-error="{raw}">\n<a href="?page=sgsr_subscription">upgrade</a></div>'
    if PRODUCT == "timer-countdown":
        if path != f"{PLUGINS}{FOLDER}/saveform.php":
            return None
        value = safe if safe is not None else raw
        return 200, f"<title>Save form</title>\n<body>\n{value}HOLAAAAAAAAAAAAAAAA</body>"
    if path != f"{PLUGINS}{FOLDER}/views/register.php" or PATCHED_IMAGE:
        return None
    value = safe if safe is not None else slashed
    return 200, (f'<title>Feedify | Signup</title><input type="text" name="email" value="{value}" placeholder="Email">'
                 '<input type="hidden" name="feedify_cmd" value="feedify_register" />')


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
        path = unquote(url.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            values = " ".join(v[0] for v in query.values())
            return self._send(200, f"<p>you sent {values}</p>")
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == README and MODE != "noreadme":
            return self._send(200, readme(), "text/plain")
        found = None if MODE in ("other", "noactive") else page(path, query)
        if found:
            return self._send(*found)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
