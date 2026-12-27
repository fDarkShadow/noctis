#!/usr/bin/env python3
"""WordPress plugin missing-authorization mock (CVE-2024-32776, -32675, -32805, -3295, -32509).

MOCK_MODE=vuln|patched, LOT5155_PRODUCT selects the plugin, LOT5155_PREFIX a sub-directory install.
LOT5155_VARIANT: other (another product), old (a release that must only be read: Order Limit 1.0.0,
Social Snap 1.3.4, User Registration 3.0.4.1), notoken (no token on any page),
catchall (same success-looking answer to every request), libs (only bundled library assets)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT5155_PRODUCT", "")
PREFIX = os.environ.get("LOT5155_PREFIX", "")
VARIANT = os.environ.get("LOT5155_VARIANT", "")
TOKEN = "a1b2c3d4e5"
REMOVED = '{"success":true,"data":{"message":"User profile picture removed successfully"}}'

# product -> (slug, readme title, vulnerable release, fixed release)
README = {
    "apppresser": ("apppresser", "AppPresser - Mobile App Framework", "4.3.0", "4.3.1"),
    "orderlimit": ("wc-order-limit-lite", "Order Limit for WooCommerce", "2.0.0", "2.0.1"),
    "socialsnap": ("socialsnap", "Social Share Buttons by Social Snap", "1.3.5", "1.3.6"),
    "userreg": ("user-registration", "User Registration - Custom Registration Form", "3.1.5", "3.2.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _catchall(self):
        if PRODUCT == "socialsnap":
            return self._send(302, "", headers=[("Location", "/wp-admin/admin.php?page=socialsnap-settings")])
        if PRODUCT == "userreg":
            if not self.command == "POST":
                return self._send(200, '"user_registration_profile_picture_remove_nonce":"%s"' % TOKEN)
            return self._send(200, REMOVED, "application/json")
        return self._send(200, '{"status":false}', "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            # Order Limit and Social Snap need a matching readme before it sends its request
            if not (PRODUCT in ("orderlimit", "socialsnap") and url.path.endswith("/readme.txt")):
                return self._catchall()
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if PRODUCT in README:
            slug, title, vulnerable, fixed = README[PRODUCT]
            if path == "/wp-content/plugins/%s/readme.txt" % slug:
                if VARIANT == "other":
                    return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain")
                version = vulnerable if VULN else fixed
                if VARIANT == "old":
                    version = {"orderlimit": "1.0.0", "userreg": "3.0.4.1", "socialsnap": "trunk"}.get(PRODUCT, version)
                if version == "trunk":
                    return self._send(200, "=== %s ===\nStable tag: trunk\n\n== Changelog ==\n\n= 1.3.4 =\n- Fix\n" % title, "text/plain")
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        if PRODUCT == "costestimation" and path == "/":
            version = "10.1.76" if VULN else "10.1.77"
            base = PREFIX + "/wp-content/plugins/WP_Estimation_Form/assets/js/"
            if VARIANT == "libs":
                return self._send(200, '<script src="%sbootstrap.min.js?ver=8.1"></script>' % base)
            if VARIANT == "other":
                return self._send(200, "<html><title>Blog</title></html>")
            return self._send(200, '<script src="%slfb_frontend.min.js?ver=%s"></script>' % (base, version))
        if PRODUCT == "userreg" and path == "/registration/" and VARIANT not in ("notoken", "other"):
            return self._send(200, '<script>var user_registration_params = {"ajax_url":"x",'
                                   '"user_registration_profile_picture_remove_nonce":"%s"};</script>' % TOKEN)
        if PRODUCT == "socialsnap" and path == "/wp-admin/admin-ajax.php":
            query = parse_qs(url.query)
            if VULN and VARIANT != "other" and query.get("ss_network_authorized") == ["facebook_shares"]:
                return self._send(302, "", headers=[(
                    "Location", PREFIX + "/wp-admin/admin.php?page=socialsnap-settings#ss_social_share_networks_display-ss")])
            return self._send(400, "0")
        if path == "/":
            return self._send(200, "<html><title>Blog</title></html>")
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace"))
        if VARIANT == "catchall":
            return self._catchall()
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or VARIANT == "other":
            return self._send(404, "Not found")
        action = form.get("action", [""])[0]
        if PRODUCT == "orderlimit" and action == "xsollwc_support_form":
            if VULN:
                return self._send(200, '{"status":false}', "application/json")
            return self._send(200, "")
        if PRODUCT == "userreg" and action == "user_registration_profile_pic_remove":
            if not VULN:
                return self._send(400, "0")
            if form.get("security") != [TOKEN]:
                return self._send(403, "-1")
            return self._send(200, REMOVED, "application/json")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
