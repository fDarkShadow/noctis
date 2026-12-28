#!/usr/bin/env python3
# Mock of the WordPress plugins and theme of CVE-2025-31018 (FireDrum Email Marketing), -31021 (Mobile Smart),
# -31027 (Tiger theme), -31028 (WP Hide Categories) and -31029 (replyMail). MOCK_PRODUCT picks one. Plugin readme
# titles, Stable tags and changelogs are those of the official packages; where no fixed release exists the patched
# readmes are invented next releases, and the Tiger style.css is invented (no official copy). The FireDrum form, its
# REST page and its pop-up reply are shaped on the official 1.64 and 1.65 packages run on a real WordPress.
# MOCK_MODE: vuln (form on the home page), vuln_page (form on another page), vuln_modal (pop-up forms only),
# vuln_noform (readme only), patched, namesake (Tiger: an unrelated theme of the same name), other (another product) or reflector (every request is echoed raw).
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "firedrum")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")


def readme(title, tag, *versions, extra=""):
    log = "".join(f"= {v} =\n* Changes\n\n" for v in versions)
    return f"=== {title}\n{extra}Stable tag: {tag}\n\n== Changelog ==\n\n{log}"


def mobile(*versions):
    text = readme("Plugin Name ===", "trunk", extra="Contributors: dolby_uk\n")
    return text + "The Mobile Smart plugin allows your site to switch theme.\n\n" + "".join(f"= {v}\n* Changes\n\n" for v in versions)


def style(version):
    return ("/*\nTheme Name: Tiger\nAuthor: jocoxdesign\nDescription: Social network theme for BuddyPress.\n"
            f"Version: {version}\n*/\n")


PLUGINS = "/wp-content/plugins/"
# key: (public file, vulnerable content, fixed content)
PRODUCTS = {
    "firedrum": (PLUGINS + "firedrum-email-marketing/readme.txt",
                 readme("FireDrum Email Marketing ===", "1.64", "1.60"),
                 readme("FireDrum Email Marketing ===", "1.65", "1.65", "1.60")),
    "mobile": (PLUGINS + "mobile-smart/readme.txt", mobile("1.3.16", "1.3.15"), mobile("1.3.17", "1.3.16")),
    "tiger": ("/wp-content/themes/tiger/style.css", style("2.0"), style("2.1")),
    "hide": (PLUGINS + "wp-hide-categories/readme.txt",
             readme("WP Hide Categories ===", "1.0", "1.0"), readme("WP Hide Categories ===", "1.1", "1.1", "1.0")),
    "reply": (PLUGINS + "replymail/readme.txt",
              readme("replyMail ===", "1.2.0", "1.2.0"), readme("replyMail ===", "1.2.1", "1.2.1", "1.2.0")),
}
PATH, VULN, FIXED = PRODUCTS[PRODUCT]


def form(query):
    """Signup form of the shortcode: 1.64 prints the decoded firedrum-m value, 1.65 strips its tags and escapes it."""
    raw = parse_qs(query).get("firedrum-m", [""])[0]
    message = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
    if MODE == "patched":
        message = re.sub(r"<[^>]*>?", "", message).replace('"', "&quot;")
    return ('<div class="firedrum_signup"><form method="POST" action="" class="firedrum_signup_form">'
            f'<div class="firedrum_message" id="firedrum_message">{message}</div></form></div>')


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
        if MODE == "reflector":
            return self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path, query = url.path[len(PREFIX):], parse_qs(url.query)
        if MODE == "namesake" and path == PATH:
            return self._send(200, "/*\nTheme Name: Tiger\nAuthor: Someone Else\nVersion: 1.0\n*/\n"
                              "/* Social network icons, BuddyPress tweaks */\n", "text/css")
        if MODE == "other":
            if path == PATH:
                return self._send(200, readme("Some Other Product ===", "0.1", "0.1"), "text/plain")
            return self._send(200, "<html><body>Home</body></html>") if path == "/" else self._send(404, "Not found")
        if path == PATH:
            return self._send(200, FIXED if MODE == "patched" else VULN, "text/plain; charset=utf-8")
        if PRODUCT != "firedrum":
            return self._send(404, "Not found")
        on_home = MODE in ("vuln", "patched")
        if path == "/" and "rest_route" in query:
            pages = []
            if MODE == "vuln_page":
                link = f"http://blog.example{PREFIX}/?page_id=6"
                pages = [{"id": 6, "link": link, "content": {"rendered": form("")}}]
            return self._send(200, json.dumps(pages), "application/json; charset=UTF-8")
        if path == "/":
            shown = on_home or (MODE == "vuln_page" and query.get("page_id") == ["6"])
            assets = f'<script src="{PREFIX}{PLUGINS}firedrum-email-marketing/public/js/scrollTo.js"></script>'
            return self._send(200, f"<html><head>{assets}</head><body>{form(url.query) if shown else 'Home'}</body></html>")
        if path == "/wp-admin/admin-ajax.php" and query.get("action") == ["firedrum_get_modal_forms"]:
            forms = [{"content": form(url.query)}] if MODE in ("vuln_modal", "patched") else []
            # PHP json_encode escapes "/" and leaves "<" and ">" as they are.
            body = json.dumps({"forms": forms}).replace("/", "\\/")
            return self._send(200, body, "application/json; charset=utf-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
