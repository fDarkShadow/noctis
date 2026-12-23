#!/usr/bin/env python3
# Mock for CVE-2026-53952 — GetSimple CMS admin/setup.php reachable on an installed site.
# Markup copied from the official sources run under PHP.
#
# GS_MODE
#   vuln         : CE 3.3.21 serves the account creation form.
#   vuln_classic : GetSimple 3.4.0a serves the form.
#   patched      : CE 3.3.23.1 installed site: 403 "Already installed".
#   fresh        : CE 3.3.23.1 not installed yet: the form is served by a fixed version (clean).
#   removed      : setup.php deleted: 404 (clean).
#   other        : another product with a setup.php form and no GetSimple generator (clean).
# GS_DIR : installation folder ("" or "/getsimple").
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GS_MODE", "patched")
DIR = os.environ.get("GS_DIR", "")

FORM = ('<form action="setup.php" method="post" accept-charset="utf-8" >\n'
        '<input name="siteurl" type="hidden" value="http://localhost/" />\n'
        '<p><label for="user" >Username:</label><input class="text" name="user" id="user" type="text" value="" /></p>\n'
        '<p><input class="submit" type="submit" name="submitted" value="Install Now!" /></p>\n'
        '</form>\n')


def page(title, heading, generator):
    return ('<!DOCTYPE html>\n<html lang="en">\n<head>\n\t<title>%s</title>\n%s</head>\n<body>\n'
            '<h1>%s</h1>\n%s</body>\n</html>\n') % (title, generator, heading, FORM)


def ce(version):
    return page("GetSimple CE &raquo; Installation", "GetSimple CE",
                '\t<meta name="generator" content="GetSimple - %s" /> \n' % version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path != DIR + "/admin/setup.php" or MODE == "removed":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        elif MODE == "vuln":
            self._send(200, ce("3.3.21"))
        elif MODE == "vuln_classic":
            self._send(200, page("GetSimple &middot; Installation &middot; ", "GetSimple",
                                 '\t <meta name="generator" content="GetSimple - 3.4.0a" />\n'))
        elif MODE == "patched":
            self._send(403, '<p><strong>Already installed.</strong> The installer is disabled on an installed site.</p>')
        elif MODE == "fresh":
            self._send(200, ce("3.3.23.1"))
        else:
            self._send(200, page("Installation", "Setup", ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
