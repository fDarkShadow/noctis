#!/usr/bin/env python3
# WordPress with WP Hotel Booking (CVE-2024-12370, version test). Modes (MODE): vuln (2.1.5), patched (2.1.6),
# other (another plugin's readme at that path).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/wp-content/plugins/wp-hotel-booking/readme.txt":
            name, version = ("Another Booking", "2.1.5") if MODE == "other" else ("WP Hotel Booking", "2.1.6" if MODE == "patched" else "2.1.5")
            code, body = 200, f"=== {name} ===\nContributors: thimpress, leehld\nStable tag: {version}\n"
        else:
            code, body = 404, "Not found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
