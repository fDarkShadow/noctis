#!/usr/bin/env python3
# Readme files of five closed WordPress plugins (kStats Reloaded, Libro de Reclamaciones,
# Document Management System, WoWHead Tooltips, Theme Blvd Sliders).
# Modes: vuln (published releases), patched (a later release), other (unrelated plugins).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KSTATS_WOWHEAD_MODE", "patched")


def readmes():
    fixed = MODE == "patched"
    pick = lambda old, new: new if fixed else old
    other = MODE == "other"

    def title(name):
        return "Another Plugin" if other else name

    return {
        "kstats-reloaded/readme.txt": "=== Plugin Name ===\r\nStable tag: %s\r\n\r\n%s\r\n" % (
            pick("0.7.4", "0.7.5"), "Another statistics plugin." if other else "Use kStats to collect statistics."),
        "libro-de-reclamaciones/README.txt": "=== Plugin Name ===\r\nPlugin Name: %s\r\nStable Tag: %s\r\n" % (
            title("Libro de Reclamaciones"), pick("1.0.5", "1.0.6")),
        "dms/readme.txt": "=== Plugin Name ===\r\nDonate link: http://%s\r\nStable tag: trunk\r\n\r\n"
            "== Changelog ==\r\n\r\n= %s =\r\n* Change.\r\n\r\n= 1.23 =\r\n* Change.\r\n" % (
            "example.org" if other else "www.blitzenware.com", pick("1.24", "1.25")),
        "wowhead-tooltips/readme.txt": "=== %s ===\r\nStable tag: trunk\r\n\r\n== Changelog ==\r\n\r\n"
            "* %s Version bump\r\n* 2.0.0 Added shortcode\r\n" % (title("WoWHead Tooltips"), pick("2.0.1", "2.0.2")),
        "theme-blvd-sliders/readme.txt": "=== %s ===\r\nStable Tag: %s\r\n" % (
            title("Theme Blvd Sliders"), pick("1.2.5", "1.2.6")),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        body = readmes().get(path.removeprefix("/wp-content/plugins/"))
        code = 200 if body is not None else 404
        body = (body if body is not None else "Not found").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
