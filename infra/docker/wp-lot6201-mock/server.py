#!/usr/bin/env python3
"""WordPress mock for CVE-2025-47574, 47611, 47613, 47618 and 47652.

LOT6201_PRODUCT: school | usermeta | bmi | infility.
LOT6201_MODE: vuln | patched.
LOT6201_VARIANT: "" | other (another product) | noreadme | libs (only bundled libraries) | nopage (bmi: readme only).
LOT6201_BASE: directory WordPress lives in ("" or "/blog"); nothing answers outside it.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

PRODUCT = os.environ.get("LOT6201_PRODUCT", "school")
VULN = os.environ.get("LOT6201_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6201_VARIANT", "")
BASE = os.environ.get("LOT6201_BASE", "")
PLUGINS = "/wp-content/plugins/"

# slug, readme title, affected version, fixed version
READMES = {
    "school": ("school-management", "School Management", "92.0.0", "93.0.0"),
    "usermeta": ("user-meta", "User Meta - User Profile Builder and User management plugin", "3.1.2", "3.1.3"),
    "bmi": ("bmi-adultkid-calculator", "BMI Adult & Kid Calculator", "1.2.2", "1.2.4"),
}


def assets():
    if PRODUCT == "school":
        v = "92.0.0" if VULN else "93.0.0"
        if VARIANT == "libs":
            return [f"school-management/assets/js/swiper.min.js?ver={v}", f"school-management/lib/select2/select2.js?ver={v}"]
        return [f"school-management/assets/js/public.js?ver={v}", f"school-management/assets/css/style.css?ver={v}"]
    if PRODUCT == "infility":
        if VARIANT == "libs":
            return ["infility-global/js/jquery.min.js?ver=2.1.0"]
        return [f"infility-global/js/global.js?ver={'2.13.4' if VULN else '2.13.5'}"]
    return []


def calculator(query):
    """The inline script of a result link, as the plugin writes it."""
    body = '<input id="calc_height_input"><input id="calc_weight_input">'
    if query.get("redirect") != ["1"]:
        return body
    height = query.get("height", [""])[0]
    attr = height.replace("&", "&amp;").replace('"', "&quot;").replace("'", "&#039;").replace("<", "&lt;").replace(">", "&gt;")
    number = re.match(r"-?\d+(\.\d+)?", height)
    raw = attr if VULN else (number.group(0) if number else "0")
    return body + f"<script>\n$('#calc_height_input').val('{attr}');\n    height = {raw};\n</script>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if not url.path.startswith(BASE + "/"):
            return self._send(404, "Not found")
        path = url.path[len(BASE):]
        if VARIANT == "other":
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            return self._send(200, f'<html><script src="{BASE}{PLUGINS}another/js/global.js?ver=1.0.0"></script></html>')
        if PRODUCT in READMES:
            slug, title, old, new = READMES[PRODUCT]
            if path == f"{PLUGINS}{slug}/readme.txt" and VARIANT not in ("noreadme", "libs"):
                return self._send(200, f"=== {title} ===\nStable tag: {old if VULN else new}\n\n== Description ==\n", "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        if PRODUCT == "bmi" and VARIANT != "nopage":
            if query.get("rest_route") == ["/wp/v2/pages"]:
                return self._send(200, '[{"id":4}]', "application/json")
            if query.get("page_id") == ["4"]:
                return self._send(200, f"<html>{calculator(query)}</html>")
        tags = "".join(f'<script src="{BASE}{PLUGINS}{a}"></script>' for a in assets())
        self._send(200, f"<html><head>{tags}</head><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
