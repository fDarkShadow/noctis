#!/usr/bin/env python3
"""Five WordPress plugins: readme files, one streaming script and one REST route (static replies).

CVE_PRODUCT: plugin slug (see PLUGINS)
CVE_MODE:    vuln (last affected release) | patched (first fixed release)
CVE_VARIANT: "" | other (another plugin's readme, no route) | catchall (same reply to every URL)
             | old_readme (affected release with the plugin's earlier title and contributors)
             | readme_only (script and route closed, readme still served)
             | latest (TokenICO release that checks the transaction itself)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote
from mocklib import serve

TOKENICO = "tokenico-cryptocurrency-token-launchpad-presale-ico-ido-airdrop"
# slug -> (readme title, contributors, last affected release, first fixed release)
PLUGINS = {
    "media-library-assistant": ("Media Library Assistant", "dglingren", "3.29", "3.30"),
    "woo-smart-quick-view": ("WPC Smart Quick View for WooCommerce", "wpclever", "4.2.5", "4.2.6"),
    TOKENICO: ("Cryptocurrency (Token), Launchpad (Presale), ICO & IDO, Airdrop by TokenICO", "BeycanPress",
               "2.4.6", "2.4.8"),
    "wplegalpages": ("Privacy Policy Generator, Terms & Conditions Generator WordPress Plugin : WP Legal Pages",
                     "wplegalpages", "3.5.1", "3.5.2"),
    "paid-member-subscriptions": ("Paid Membership Subscriptions - Effortless Memberships, Recurring Payments & "
                                  "Content Restriction", "cozmoslabs", "2.16.4", "2.16.5"),
}
SLUG = os.environ.get("CVE_PRODUCT", "media-library-assistant")
TITLE, AUTHOR, LAST, FIXED = PLUGINS[SLUG]
VULN = os.environ.get("CVE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("CVE_VARIANT", "")
VERSION = LAST if VULN else FIXED
if VARIANT == "latest":
    VERSION = "2.4.14"
if VARIANT == "old_readme":
    TITLE, AUTHOR, VERSION = ("Privacy Policy Generator, Terms & Conditions Generator WordPress Plugin : WPLegalPages",
                              "WPEka Club", "3.0.0")
if VARIANT == "other":
    TITLE, AUTHOR = "Hello Dolly", "matt"


def die(line, message, code):
    return "%s mla_image_processor_die( '%s', '22', '%s' )" % (line, message, code)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        path, _, query = unquote(self.path).partition("?")
        if VARIANT == "catchall":
            return self._send(200, '{"success":false,"errorCode":"ER200","message":"Presale record not found"}')
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            # The real Media Library Assistant readme starts with a byte order mark.
            bom = "\ufeff" if SLUG == "media-library-assistant" else ""
            readme = bom + "=== %s ===\nContributors: %s\nStable tag: %s\n" % (TITLE, AUTHOR, VERSION)
            return self._send(200, readme, "text/plain")
        if VARIANT in ("other", "readme_only"):
            return self._send(404, "Not found", "text/plain")
        # Releases from 3.30 no longer ship the script.
        if (SLUG == "media-library-assistant" and VULN
                and path == "/wp-content/plugins/media-library-assistant/includes/mla-stream-image.php"):
            if query.startswith("mla_stream_file=file://") and query.endswith(".txt"):
                return self._send(200, die(297, "unsupported file type", 500), "text/html")
            return self._send(200, die(297, "invalid mla_stream_file", 500), "text/html")
        nonce = path == "/wp-json/tokenico/request-nonce" or (
            path == "/" and query == "rest_route=/tokenico/request-nonce")
        if SLUG == TOKENICO and nonce:
            if VULN and VARIANT != "latest":
                return self._send(404, '{"code":"rest_no_route","message":"No route was found.","data":{"status":404}}')
            return self._send(200, '{"success":true,"errorCode":null,"message":"ok","data":"0000000000"}')
        route = path == "/wp-json/tokenico/create-sale-record" or (
            path == "/" and query == "rest_route=/tokenico/create-sale-record")
        if SLUG == TOKENICO and self.command == "POST" and route:
            message = "Invalid nonce"
            if VULN or VARIANT == "latest":
                message = "Presale record not found" if form.get("presaleKey") else "Missing key"
            return self._send(200, '{"success":false,"errorCode":"ER200","message":"%s","data":null}' % message)
        return self._send(404, "Not found", "text/plain")

    do_GET = do_POST = _handle


if __name__ == "__main__":
    serve(Handler, HTTPServer)
