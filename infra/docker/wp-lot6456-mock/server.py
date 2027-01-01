#!/usr/bin/env python3
"""WordPress mock for the lot 6456 plugin and theme checks.

LOT_PRODUCT picks the installed extension. LOT_MODE: vuln, patched, other
(extension absent), inactive (old files, actions not registered), blocked
(admin-ajax refused), subdir (WordPress under /blog/), catchall (every URL
answers the same page), configured (Time Slot with notifications enabled),
nopages (Projectopia without public client pages), old (a release too old
to be probed: only the version may be reported).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "")
MODE = os.environ.get("LOT_MODE", "patched")
PATCHED = MODE == "patched"
BASE = "/blog/" if MODE == "subdir" else "/"
NONCE = "0a1b2c3d4e"
# slug: (readme title, vulnerable version, fixed version)
PLUGINS = {
    "user-registration-using-contact-form-7": ("User Registration Using Contact Form 7", "2.5", "2.6"),
    "timeslot": ("Booking Plugin for WordPress Appointments - Time Slot", "1.4.7", "1.4.8"),
    "contest-gallery": ("Contest Gallery \u2013 Upload, Vote & Sell with PayPal and Stripe", "28.0.2", "28.0.3"),
    "projectopia-core": ("Projectopia - Project Management Tool", "5.1.19", "5.1.21"),
}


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
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        url = urlsplit(self.path)
        if not url.path.startswith(BASE) or MODE == "other":
            return self._send(404, "Not found")
        rel = url.path[len(BASE):]
        if PRODUCT == "resido" and rel == "wp-content/themes/resido/style.css":
            ver = "3.7" if PATCHED else "3.6"
            return self._send(200, f"/*\nTheme Name: Resido\nVersion: {ver}\nText Domain: resido\n*/\n", "text/css")
        if PRODUCT in PLUGINS and rel == f"wp-content/plugins/{PRODUCT}/readme.txt":
            title, old, new = PLUGINS[PRODUCT]
            ver = new if PATCHED else old
            if MODE == "old":
                ver = {"timeslot": "1.0.0", "contest-gallery": "21.0.0"}[PRODUCT]
            return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {ver}\nLicense: GPLv2\n", "text/plain")
        page = rel == "client-login/" or "pagename=client-login" in url.query
        if PRODUCT == "projectopia-core" and MODE != "nopages" and page:
            return self._send(200, f'<script>var localisation = {{"global_nonce":"{NONCE}"}};</script>')
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if urlsplit(self.path).path != BASE + "wp-admin/admin-ajax.php" or MODE == "other":
            return self._send(404, "Not found")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        action = form.get("action", [""])[0]
        active = MODE != "inactive"
        if active and PRODUCT == "user-registration-using-contact-form-7" and action == "get_cf7_form_data" and not PATCHED:
            return self._send(200, '{"response":"error","formtag":"<option value=\\"\\">No tag found<\\/option>"}', "application/json")
        if active and PRODUCT == "timeslot" and action == "tslot_appt_email" and not PATCHED:
            if MODE != "configured":
                return self._send(200, "0")
            if form.get("date", [""])[0] == "noctis-invalid":
                return self._send(500, '<p>There has been a critical error on this website.</p><p><a href="https://wordpress.org/documentation/article/faq-troubleshooting/">Learn more about troubleshooting WordPress.</a></p>')
            return self._send(200, "0")
        if active and PRODUCT == "contest-gallery" and action == "cg_check_wp_admin_upload_v10" and not PATCHED:
            if form.get("cgVersionScripts", ["28.0.2"])[0] != "28.0.2":
                return self._send(200, "newversion")
            return self._send(200, "")
        if active and PRODUCT == "projectopia-core" and action == "pto_delete_file":
            if PATCHED:
                return self._send(200, '{"success":false,"data":"Authentication required."}', "application/json")
            if form.get("pto_nonce", [""])[0] != NONCE:
                return self._send(403, "-1")
            return self._send(200, "")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
