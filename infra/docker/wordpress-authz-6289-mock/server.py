#!/usr/bin/env python3
"""WordPress mock for five missing-authorization checks; MOCK_PLUGIN picks the plugin."""
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WPAUTHZ_MODE", "patched") == "vuln"
PLUGIN = os.environ.get("MOCK_PLUGIN", "wemail")
# "": the plugin; "off": readme only (no usable page or route); "catchall": every
# request gets the same vulnerable-looking answer; "other": a site without the plugin.
ACTIVE = os.environ.get("MOCK_ACTIVE", "")
NONCE = "0a1b2c3d4e"

READMES = {
    "wemail": ("readme.txt", "weMail - Email Marketing, Lead Generation", "2.0.7", "2.0.8"),
    "social-photo-feed-widget": ("readme.txt", "Widgets for Social Photo Feed", "1.8", "1.8.1"),
    "mailin": ("readme.txt", "Brevo - Email, SMS, Web Push, Chat, and more.", "3.3.0", "3.3.1"),
    "bit-form": ("readme.txt", "Bit Form - Custom Contact Form, Multi Step", "2.21.6", "2.21.7"),
    "all-in-one-video-gallery": ("README.txt", "All-in-One Video Gallery", "4.6.4", "4.7.1"),
}

REPORT = """<pre>URL: http://mock.local
MySQL Version: 10.11.20
WP Table Prefix: wp_
WP Version: 6.8.3
Plugin: Widgets for Social Photo Feed
Plugin Version: 1.8
</pre>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        self._send(404, '{"code":"rest_no_route","data":{"status":404}}')

    def _route(self, method):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if ACTIVE == "catchall":
            return self._send(200, '{"success":false}', extra={"Allow": "DELETE"})
        if ACTIVE == "other":
            return self._send(404, "Not found", "text/html")

        readme, title, old, new = READMES[PLUGIN]
        if method == "GET" and url.path == f"/wp-content/plugins/{PLUGIN}/{readme}":
            version = old if VULN else new
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if ACTIVE == "off":
            return self._missing()
        handler = getattr(self, "_" + PLUGIN.replace("-", "_"))
        return handler(method, url, query, route, data)

    def _wemail(self, method, url, query, route, data):
        if method == "GET" and route == "/wp/v2/pages":
            return self._send(200, '[{"link":"http:\\/\\/mock.local\\/subscribe\\/"}]')
        if method == "GET" and url.path == "/subscribe/":
            page = ('<script>var weMail = {"restURL":"http:\\/\\/mock.local\\/wp-json\\/wemail\\/v1",'
                    f'"nonce":"{NONCE}","cdn":"https:\\/\\/cdn.getwemail.io"}};</script>')
            return self._send(200, page, "text/html")
        if method == "GET" and url.path == "/":
            return self._send(200, "<html><body>Home</body></html>", "text/html")
        if method == "POST" and route == "/wemail/v1/forms/noctis":
            if VULN and self.headers.get("X-WP-Nonce") == NONCE:
                return self._send(422, '{"code":"invalid_form_data","message":"Invalid form data","data":{"status":422}}')
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}')
        return self._missing()

    def _social_photo_feed_widget(self, method, url, query, route, data):
        if method == "GET" and route == "/trustindex_feed_hook_instagram/troubleshooting":
            if not VULN:
                return self._send(400, '{"code":"missing_public_id","data":{"status":400}}')
            stamp = self.headers.get("X-Timestamp", "")
            want = hmac.new(b"", stamp.encode(), hashlib.sha256).hexdigest()
            if self.headers.get("X-Signature") == want:
                return self._send(200, REPORT, "text/html; charset=UTF-8")
            return self._send(403, '{"code":"invalid_signature","data":{"status":403}}')
        return self._missing()

    def _mailin(self, method, url, query, route, data):
        if method == "DELETE" and route == "/mailin/v1/mailin_disconnect":
            if VULN:
                return self._send(200, "", extra={"Allow": "DELETE"})
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', extra={"Allow": "DELETE"})
        return self._missing()

    def _bit_form(self, method, url, query, route, data):
        if method == "POST" and url.path == "/wp-admin/admin-ajax.php":
            if query.get("action") != ["bitforms_trigger_workflow"]:
                return self._send(400, "0", "text/html")
            if VULN:
                return self._send(200, '{"success":false}')
            return self._send(400, '{"success":false,"data":{"message":"Invalid request data"}}')
        return self._missing()

    def _all_in_one_video_gallery(self, method, url, query, route, data):
        if method == "GET" and query.get("pagename") == ["player-embed"] and url.path == "/":
            page = ("<script>xmlhttp.open( 'GET', 'http://mock.local/wp-admin/admin-ajax.php?"
                    f"action=aiovg_update_views_count&post_id=0&security={NONCE}', true );</script>")
            return self._send(200, page, "text/html")
        if method == "POST" and url.path == "/wp-admin/admin-ajax.php":
            form = parse_qs(data)
            if form.get("action") != ["aiovg_get_bunny_stream_video"] or not VULN:
                return self._send(400, "0", "text/html")
            if form.get("security") != [NONCE]:
                return self._send(403, "-1", "text/html")
            return self._send(200, '{"success":false,"data":{"error":"Invalid API Credentials."}}')
        return self._missing()

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_DELETE(self):
        self._route("DELETE")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
