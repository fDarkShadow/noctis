#!/usr/bin/env python3
"""WordPress mock for the Tickera, FOX, Grid Plus and Timetics 2024 feeds (MOCK_PRODUCT).

MOCK_MODE: vuln | patched | other (WordPress without the plugin) | catchall (echoes every request)
           | blocked (admin-ajax refused, readme only).
MOCK_PREFIX mounts WordPress under a sub-directory.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "tickera")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
NONCE = "9ccca4cb3b"

# product: (slug, readme title, affected version, fixed version)
PRODUCTS = {
    "tickera": ("tickera-event-ticketing-system", "Tickera - WordPress Event Ticketing", "3.5.4.4", "4.0.0.1"),
    "fox": ("woocommerce-currency-switcher", "FOX - Currency Switcher Professional for WooCommerce", "1.4.2.2", "1.4.2.3"),
    "gridplus": ("grid-plus", "Grid Plus - Unlimited grid layout", "1.3.5", "1.3.6"),
    "timetics": ("timetics", "WP Timetics- AI-powered Appointment Booking Calendar", "1.0.21", "1.0.22"),
}
CAPTION = re.compile(r'\[caption id="?a"?\](.*?)\[/caption\]', re.S)
CRITICAL = "<p>There has been a critical error on this website.</p>"


def shortcodes(text):
    """A shortcode tag ends at the first "]"; the injected caption then renders its content."""
    return CAPTION.sub(r"\1", text)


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

    def _ajax(self, args):
        action = args.get("action", "")
        fixed = MODE == "patched"
        if PRODUCT == "tickera" and action == "add_to_cart":
            # 4.0 renders the button without do_shortcode and asks for another nonce
            if fixed or args.get("nonce") != NONCE:
                return self._send(200, "0")
            return self._send(200, shortcodes(args.get("tc_title", "")) + '" quantity=""]')
        if PRODUCT == "fox" and action == "woocs_rates_current_currency":
            table = '<div class="woocs_rates_shortcode"><table></table></div>'
            if fixed:
                return self._send(200, table)
            return self._send(200, table + shortcodes(args.get("exclude", "")) + '" precision="2"]')
        if PRODUCT == "gridplus" and action == "grid_plus_load_by_category":
            if args.get("nonce") != NONCE:
                return self._send(403, "-1")
            name = args.get("grid_name", "")
            if not fixed:
                name = shortcodes(name)
            return self._send(200, 'Missing parameter "name" in shortcode' + name)
        if PRODUCT == "timetics" and action == "makestaff" and not fixed:
            return self._send(500, CRITICAL)
        return self._send(400, "0")

    def _route(self):
        url = urlsplit(self.path)
        path = url.path
        args = {k: v[0] for k, v in parse_qs(url.query).items()}
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
            args.update({k: v[0] for k, v in form.items()})
        if MODE == "catchall":
            echo = unquote(self.path) + str(args)
            return self._send(200, f"<html>grid-plus-inner woocs_rates_shortcode critical error {echo}</html>")
        if PREFIX:
            if path == "/":
                return self._send(200, f'<html><body><a href="{PREFIX}/">Blog</a></body></html>')
            if not path.startswith(PREFIX + "/"):
                return self._send(404, "Not found")
            path = path[len(PREFIX):]
        slug, title, affected, fixed_version = PRODUCTS[PRODUCT]
        active = MODE != "other"
        if path == "/":
            head = "<style>" + "a{}" * 12000 + "</style>"
            script = ""
            if PRODUCT == "tickera" and active:
                script = ('<script>var tc_ajax = {"ajaxUrl":"/wp-admin/admin-ajax.php",'
                          f'"ajaxNonce":"{NONCE}"}};</script>')
            return self._send(200, f'<html><head>{head}{script}</head><body>'
                                   f'<a href="{PREFIX}/gallery/">Gallery</a></body></html>')
        if path == "/gallery/" and PRODUCT == "gridplus" and active:
            head = "<style>" + "a{}" * 12000 + "</style>"
            return self._send(200, f'<html><head>{head}</head><body><div class="grid-stack-container grid-plus-inner" '
                                   f'data-nonce="{NONCE}"></div></body></html>')
        if path == f"/wp-content/plugins/{slug}/readme.txt" and active:
            version = fixed_version if MODE == "patched" else affected
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if path == "/wp-admin/admin-ajax.php":
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            if not active:
                return self._send(400, "0")
            return self._ajax(args)
        return self._send(404, "Not found")

    def do_GET(self):
        self._route()

    def do_POST(self):
        self._route()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
