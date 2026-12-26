#!/usr/bin/env python3
"""WPB Popup for Contact Form 7, Download Manager, kk Star Ratings mock (CVE-2024-11038, 11740, 11977).

LOT4114_MODE: vuln, patched, blind (vulnerable releases, probes ignored), other (no such plugin)
or echo (every parameter is reflected as text, nothing is executed).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT4114_MODE", "patched")
WPB_NONCE = "a1b2c3d4e5"
KK_NONCE = "f6e7d8c9b0"
# slug: (readme title, vulnerable release, fixed release)
PLUGINS = {
    "wpb-popup-for-contact-form-7": ("WPB Popup for Contact Form 7 - CF7 Popup", "1.7.5", "1.7.6"),
    "download-manager": ("Download Manager", "3.3.03", "3.3.04"),
    "kk-star-ratings": ("kk Star Ratings - Rate Post & Collect User Feedbacks", "5.4.10.1", "5.4.10.2"),
}


def caption(value):
    """What WordPress prints when the injected caption shortcode runs."""
    m = re.search(r"\]\[caption width=\d+ caption=(\w+)\]x\[/caption\]", value)
    if MODE != "vuln" or not m:
        return ""
    return f'<figure class="wp-caption alignnone">x<figcaption class="wp-caption-text">{m.group(1)}</figcaption></figure>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        m = re.fullmatch(r"/wp-content/plugins/([a-z0-9-]+)/readme\.txt", url.path)
        if m and MODE not in ("other", "echo") and m.group(1) in PLUGINS:
            title, old, new = PLUGINS[m.group(1)]
            v = new if MODE == "patched" else old
            v = os.environ.get("LOT4114_VERSION", v)
            return self._send(200, f"=== {title} ===\nStable tag: {v}\n\n== Changelog ==\n\n= {v} =\n", "text/plain")
        if url.path != "/" or MODE == "other":
            return self._send(404, "Not found")
        scripts = (f'<script>var WPB_PCF_Vars = {{"ajaxurl":"\\/wp-admin\\/admin-ajax.php","nonce":"{WPB_NONCE}"}};</script>'
                   f'<script>var kk_star_ratings = {{"action":"kk-star-ratings","nonce":"{KK_NONCE}"}};</script>')
        extra = query.get("__wpdmxp", [""])[0]
        if MODE == "echo":
            return self._send(200, f"<html>{scripts}{extra}</html>")
        return self._send(200, f"<html>{scripts}{caption(extra)}</html>")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "other":
            return self._send(404, "Not found")
        action = form.get("action", "")
        if action == "wpb_pcf_fire_contact_form":
            if form.get("wpb_pcf_fire_popup_nonce") != WPB_NONCE:
                return self._send(403, "-1")
            value = form.get("pcf_form_id", "")
            if MODE == "echo":
                return self._send(200, value)
            if MODE == "patched":
                return self._send(200, '{"success":false,"data":"Invalid CF7 Form ID"}', "application/json")
            html = caption(value).replace('"', '\\"').replace("/", "\\/")
            return self._send(200, f'{{"success":true,"data":"{html}"}}', "application/json")
        if action == "kk-star-ratings":
            if form.get("nonce") != KK_NONCE:
                return self._send(403, '{"error":"This action is forbidden."}', "application/json")
            value = form.get("payload[noctis]", "")
            if MODE == "echo":
                return self._send(201, value)
            # Only post id 0 is accepted here: a probe must not record a vote on a real post.
            if MODE == "patched" or form.get("payload[id]") != "0":
                return self._send(403, '{"error":"This action is forbidden."}', "application/json")
            return self._send(201, '<div class="kk-star-ratings"></div>' + caption(value))
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
