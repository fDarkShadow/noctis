#!/usr/bin/env python3
"""WordPress stand-in for CVE-2024-43270, 43277, 43283 and 43290.

WP5398_MODE: vuln | patched | noleak (vulnerable versions, no comment file) | catchall (every URL returns
a comment file holding an address).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WP5398_MODE", "patched")
VULN = MODE in ("vuln", "noleak")
PLUGINS = "/wp-content/plugins/"
LEAK = ('{"1700000000-abc123":{"date":"2024-01-01 10:00","timestamp":1700000000,"name":"Visitor",'
        '"comment":"nice","WpUserId":0,"ReviewTstamp":"","Active":0,"userIP":"192.0.2.10"}}')
CLEAN = ('{"1700000000-abc123":{"date":"2024-01-01 10:00","timestamp":1700000000,"name":"Visitor",'
         '"comment":"nice","IsWpUser":0,"insert_id":1,"ReviewTstamp":"","Active":0}}')
COMMENTS = "/wp-content/uploads/contest-gallery/gallery-id-2/json/image-comments/image-comments-5.json"


def readme(title, stable, *heads):
    log = "".join("= %s =\n* change\n\n" % h for h in heads)
    return "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n%s" % (title, stable, log)


def readmes():
    v = VULN
    return {
        # the Stable tag of this plugin lags one release behind
        "wp-backitup": readme("Backup and Restore WordPress - Backup Plugin", "1.45.0" if v else "1.50.0",
                              *(["1.50", "1.45"] if v else ["2.00", "1.50"])),
        "userswp": readme("UsersWP - Front-end login form", "1.2.15" if v else "1.2.16",
                          "1.2.15 - 2024-07-31" if v else "1.2.16 - 2024-08-01"),
        "contest-gallery": readme("Contest Gallery - Photo Contest", "23.1.2" if v else "23.1.3",
                                  "23.1.2" if v else "23.1.3"),
        "atarim-visual-collaboration": readme("Atarim: Visual Website Collaboration", "4.0.1" if v else "4.0.2",
                                              "4.0.1" if v else "4.0.2"),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            return self._send(200, LEAK, "application/json")
        for slug, body in readmes().items():
            if path == PLUGINS + slug + "/readme.txt":
                return self._send(200, body)
        if path == COMMENTS and MODE != "noleak":
            return self._send(200, LEAK if VULN else CLEAN, "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
