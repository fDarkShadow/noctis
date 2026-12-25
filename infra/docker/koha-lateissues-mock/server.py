#!/usr/bin/env python3
"""Koha OPAC home page and staff login page, with versioned asset names."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# the version as it appears in asset names, or "other" for a product that is not Koha
VERSION = os.environ.get("KOHA_VERSION", "24.1102000")
# opac | staff
SITE = os.environ.get("KOHA_SITE", "opac")

OPAC = ('<meta name="generator" content="Koha" />\n'
        '<link rel="stylesheet" type="text/css" href="/opac-tmpl/bootstrap/css/opac_{v}.css" />\n'
        '<script src="/opac-tmpl/lib/jquery/jquery-3.6.0.min_{v}.js"></script>\n')
STAFF = ('<title>Log in to Koha</title>\n'
         '<link rel="stylesheet" type="text/css" href="/intranet-tmpl/prog/css/staff-global_{v}.css" />\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if VERSION == "other":
            return self._send(200, '<link rel="stylesheet" href="/static/css/opac_24.1101000.css">')
        if SITE == "opac" and path == "/cgi-bin/koha/opac-main.pl":
            return self._send(200, OPAC.format(v=VERSION))
        if SITE == "staff" and path == "/cgi-bin/koha/mainpage.pl":
            return self._send(200, STAFF.format(v=VERSION))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
