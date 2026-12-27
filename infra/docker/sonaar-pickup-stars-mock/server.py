#!/usr/bin/env python3
"""Mock of the WordPress routes used by the CVE-2024-31283 / 31343 / 31358 feeds.

LOT4176_MODE: vuln, patched, readme-only (old readme, active routes blocked),
catchall (system file and handler replies for everything), other (another plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT4176_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
ALP = "/wp-content/plugins/advanced-local-pickup-for-woocommerce/readme.txt"
STARS = "/wp-content/plugins/5-stars-rating-funnel/readme.txt"
SONAAR = "/wp-content/plugins/mp3-music-player-by-sonaar/"
OLD = MODE in ("vuln", "readme-only", "catchall", "pre45")

READMES = {
    # like the real readme, "Stable tag" does not follow the release
    ALP: "=== Advanced Local Pickup for WooCommerce ===\nStable tag: 4.0.1\n\n== Changelog ==\n\n= %s =\n* Fix\n"
    % ("1.6.2" if OLD else "1.6.3"),
    STARS: "== 5 star review funnel for Google Reviews | RRatingg ==\nStable tag: %s\n" % ("1.2.67" if OLD else "1.3.02"),
    SONAAR + "README.txt": "=== MP3 Audio Player for Music, Radio & Podcast by Sonaar ===\nStable tag: %s\n"
    % ("4.4" if MODE == "pre45" else "4.10.1" if OLD else "5.0"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            if url.path == ALP:
                return self._send(200, "=== Local Delivery Notes ===\nStable tag: 1.0.0\n")
            return self._send(404, "Not found")
        if MODE == "catchall":
            if "url" in query:
                return self._send(200, PASSWD, "application/octet-stream")
            if "rest_route" in query:
                return self._send(200, '{"success":true,"data":{"email_content":1,"pickup_location_info":1}}',
                                  "application/json")
        if url.path == "/" and query.get("rest_route"):
            if query["rest_route"][0] == "/alp_customizer/settings":
                if MODE == "vuln":
                    return self._send(200, '{"success":true,"data":{"email_content":{"title":"Email Content"},'
                                           '"pickup_location_info":{"title":"Pickup Location info"}}}',
                                      "application/json")
                if MODE == "patched":
                    return self._send(200, '{"permission":"false"}', "application/json")
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if url.path in READMES:
            return self._send(200, READMES[url.path])
        if url.path == SONAAR + "public/download.php" and MODE == "vuln":
            body = PASSWD if query.get("url") == ["/etc/passwd"] else ""
            return self._send(200, body, "application/octet-stream")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "other":
            return self._send(404, "Not found")
        handler = '{"success":0,"error":1,"message":"Error: Cheating, huh!!!"}'
        if MODE == "catchall":
            return self._send(200, handler)
        if form.get("action") == ["rrtngg_delete_leads"]:
            if MODE == "vuln":
                return self._send(200, handler)
            if MODE == "patched":
                return self._send(200, '{"success":false,"data":"Unauthorized"}', "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
