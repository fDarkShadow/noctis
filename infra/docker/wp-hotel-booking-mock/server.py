#!/usr/bin/env python3
# WordPress with WP Hotel Booking (CVE-2024-3605), replies as a real 2.1.0 / 2.1.1 gives them.
# Modes: vuln, patched, vuln_norooms (2.1.0 without a published room: readme only), catchall (same "success" reply
# to every search).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WPHB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/wp-hotel-booking/readme.txt" and MODE != "catchall":
            version = "2.1.1" if MODE == "patched" else "2.1.0"
            return self._send(200, "=== WP Hotel Booking ===\nContributors: thimpress, leehld\n"
                                   "Stable tag: " + version + "\n", "text/plain")
        q = parse_qs(url.query)
        if q.get("rest_route") != ["/wphb/v1/rooms/search-rooms"]:
            return self._send(404, "Not found")
        found = '{"status":"success","message":"","data":{"content":"<ul class=\\"hb-search-results\\"></ul>"}}'
        none = '{"status":"error","message":"Error: No rooms available!.","data":{}}'
        if MODE == "catchall":
            return self._send(200, found, "application/json")
        room_type = q.get("room_type", [""])[0]
        injected = MODE == "vuln" and re.fullmatch(r'0"\) OR \(rooms\.post_type="hb_room" AND rooms\.post_status="publish" AND "(\d+)"="(\d+)', room_type)
        ok = not room_type or bool(injected and injected[1] == injected[2])
        self._send(200, found if ok and MODE != "vuln_norooms" else none, "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
