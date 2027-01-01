#!/usr/bin/env python3
"""Mock of five WordPress plugins (WP_PRODUCT), vulnerable or patched (WP_MODE).

WP_VARIANT: "other" (another plugin's readme, no endpoint), "noajax" (admin-ajax.php blocked, readme only),
"oldtitle" (the readme heading of older releases, admin-ajax.php blocked),
"catchall" (patched readme, every admin-ajax action answers like the affected everest action and no export).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")

# product: (slug, readme heading, last affected, fixed)
PLUGINS = {
    "everestbackup": ("everest-backup", "=== Everest Backup - WordPress Cloud Backup ===", "2.3.8", "2.3.9"),
    "mdtf": ("wp-meta-data-filter-and-taxonomy-filter", "=== MDTF - Meta Data and Taxonomies Filter ===", "1.3.6", "1.3.7"),
    "linkwhisper": ("link-whisper", "Link Whisper Free", "0.9.2", "0.9.3"),
    "buddyforms": ("buddyforms", "=== BuddyForms ===", "2.10.2", "2.10.4"),
    "sendleshipping": ("official-sendle-shipping-method", "=== Sendle Shipping Plugin ===", "6.02", "6.03"),
}


def readme():
    slug, heading, last, fixed = PLUGINS[PRODUCT]
    version = last if VULN and VARIANT != "catchall" else fixed
    if VARIANT == "other":
        heading = "=== Contact Form ==="
    if VARIANT == "oldtitle":
        heading = {
            "buddyforms": "=== Post Form - Registration Form - Profile Form ===\nContributors: themekraft, buddyforms",
            "sendleshipping": "=== Plugin Name ===\nPlugin Name:       Sendle Shipping Plugin",
        }.get(PRODUCT, heading)
    if PRODUCT == "sendleshipping" and version == "6.02":
        # the 6.02 release has a keyword list on the "Stable tag" line
        tags = f"Stable tag:        shipping-delivery, woocommerce, sendle\nVersion:           {version}"
    else:
        tags = f"Stable tag: {version}"
    return f"{heading}\nContributors: someone\n{tags}\n\n== Changelog ==\n\n= {version} =\n* Fixes.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _ajax(self, query):
        action = query.get("action", [""])[0]
        if VARIANT in ("noajax", "oldtitle"):
            return self._send(403, "Forbidden")
        if VARIANT == "catchall":
            return self._send(500, '{"success":false,"data":"Unauthorized"}', "application/json")
        if not action:
            return self._send(400, "0")
        if PRODUCT == "buddyforms" and VARIANT != "other" and query.get("my_action") == ["export_form"]:
            if VULN:
                return self._send(200, '""', "application/json",
                                  {"Content-Disposition": 'attachment; filename="BuddyFormsExport.json"'})
            return self._send(403, "You are not allowed to export this form.")
        if PRODUCT == "everestbackup" and VARIANT != "other" and VULN and action == "everest_backup_activate_plugin":
            return self._send(500, '{"success":false,"data":"Unauthorized"}', "application/json")
        return self._send(400, "0")

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT in PLUGINS and url.path == f"/wp-content/plugins/{PLUGINS[PRODUCT][0]}/readme.txt":
            return self._send(200, readme())
        if url.path == "/wp-admin/admin-ajax.php":
            return self._ajax(parse_qs(url.query))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
