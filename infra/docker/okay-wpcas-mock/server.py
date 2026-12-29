#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

# Readmes of five plugins. vuln: last affected releases; patched: fixed releases (made up where none
# exists); subdir: affected, installed under /blog; other: other products in the same folders;
# echo: any page writes the request back.
MODE = os.environ.get("OKAYCAS_MODE", "patched")
FIXED = MODE == "patched"
OTHER = MODE == "other"
PLUGINS = "/wp-content/plugins/"


def readme(title, contributor, stable, heading):
    if OTHER:
        title, contributor = "Other Plugin", "someone"
    log = "\n== Changelog ==\n\n= %s =\n* Update.\n" % heading if heading else ""
    return "=== %s ===\nContributors: %s\nStable tag: %s\n%s" % (title, contributor, stable, log)


def files():
    return {
        PLUGINS + "okay-toolkit/readme.txt": readme(
            "Okay Toolkit", "okaythemes", "2.4" if FIXED else "2.3", "v2.3 - Jan 1st, 2014"),
        PLUGINS + "court-reservation/readme.txt": readme(
            "Court Reservation - Tennis Booking", "webmuehle", "1.11.0" if FIXED else "1.10.13",
            "1.11.0" if FIXED else "1.10.13"),
        PLUGINS + "id-arrays/readme.txt": readme(
            "Plugin Name", "harman79", "trunk", "2.2" if FIXED else "2.1.2"),
        PLUGINS + "mopinion-feedback-form/README.txt": readme(
            "Plugin Name", "Mopinion.com", "1.1.2" if FIXED else "1.1.1", "1.1.1"),
        PLUGINS + "wpcas/readme.txt": readme("wpCAS", "misterbisson", "1.08" if FIXED else "trunk", None),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % path)
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return self._send(404, "Not found")
            path = path[len("/blog"):]
        if path in files():
            return self._send(200, files()[path], "text/plain; charset=utf-8")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
