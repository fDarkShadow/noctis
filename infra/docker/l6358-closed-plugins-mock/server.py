#!/usr/bin/env python3
"""WordPress with five closed plugins (CVE-2025-13623/13624/13625/13626/13676).

L6358_MODE: vuln (affected releases), patched (later releases, path escaped, Twitscription removed), patched_nopathinfo
(later releases, PATH_INFO ignored, so only the version bound keeps it clean), subdir (vuln under
/wordpress), nopathinfo (server ignores PATH_INFO; only the readmes tell), other (look-alike readmes and a catch-all
that echoes the decoded path).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("L6358_MODE", "patched")
PREFIX = "/wordpress" if MODE == "subdir" else ""
PLUGINS = PREFIX + "/wp-content/plugins/"
FORM = PLUGINS + "mylco/templates/form.php"
NEW = MODE in ("patched", "patched_nopathinfo")


def readme(title, tag, text=""):
    return "=== %s ===\nContributors: x\nStable tag: %s\n\n%s\n" % (title, tag, text)


READMES = {
    "overstock-affiliate-links/readme.txt": readme("Overstock Affiliate Links", "1.2" if NEW else "1.1"),
    "wp-sos-donate/readme.txt": readme("WP-SOS-Donate Donation Sidebar Plugin", "0.9.3" if NEW else "0.9.2"),
    "justclick-subscriber/readme.txt": readme("Plugin Name", "0.2" if NEW else "0.1",
                                             "Subscribes user on JustClick mailing list after registration"),
    "mylco/readme.txt": readme("myLCO", "0.9" if NEW else "0.8.1"),
}
if not NEW:
    READMES["twitscription/README.txt"] = ("=== Twitscription ==\n\nContributors: natambu\n\n"
                                           "A WordPress plugin that allows users to login user Twitter OAUTH authentication.\n")
if MODE == "other":
    READMES = {k: readme("Another Plugin", "0.1") for k in READMES}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith(PLUGINS) and path[len(PLUGINS):] in READMES:
            return self._send(200, READMES[path[len(PLUGINS):]], "text/plain")
        if MODE == "other":
            return self._send(200, "<html>Nothing at " + unquote(path) + "</html>")
        if path == FORM or path.startswith(FORM + "/"):
            info = "" if MODE in ("nopathinfo", "patched_nopathinfo") else unquote(path[len(FORM):])
            if MODE == "patched":
                info = html.escape(info)
            return self._send(500, '<form action="%s%s?page=myLCO_edit" method="post">\n<div class="tablenav">\n' % (FORM, info))
        self._send(404, "<html>Not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
