#!/usr/bin/env python3
"""WordPress stand-in for CVE-2025-22592, 22657, 22715, 22717 and 23422.

WP2356_MODE: vuln | patched | catchall (every URL returns the link export) | libs (the donation plugin
only loads bundled libraries, so it announces no version of its own).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WP2356_MODE", "patched")
VULN = MODE == "vuln"
BASE = "/wp-content/plugins/"
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n<head>\n<title>Links for lab</title>\n'
        '<!-- generator="WordPress/6.7" -->\n</head>\n<body>\n</body>\n</opml>\n')


def home():
    ads = BASE + "WP_AttractiveDonationsSystem/assets/"
    head = '<meta name="generator" content="WordPress 6.7.1" />'
    head += '<link rel="stylesheet" href="' + ads + 'lib/bootstrap.min.css?ver=1.0.0" />'
    head += '<script src="' + ads + 'js/jquery.magnific-popup.min.js?ver=1.1.0"></script>'
    head += '<script src="' + ads + 'js/waypoints.min.js?ver=1.1.0"></script>'
    if MODE != "libs":
        ver = "1.25" if VULN else "1.26"
        head += '<script src="' + ads + 'js/donations_frontend.min.js?ver=' + ver + '"></script>'
    head += '<script src="' + BASE + 'store-locator/js/store-locator.js?ver=3.98.10"></script>'
    return "<!DOCTYPE html><html><head>" + head + "</head><body>lab</body></html>"


def readme(title, version):
    return "=== " + title + " ===\nStable tag: " + version + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "catchall":
            if url.path == BASE + "store-locator/readme.txt":
                return self._send(200, readme("Store Locator", "3.98.10"), "text/plain")
            return self._send(200, OPML, "text/xml")
        if url.path == BASE + "store-locator/readme.txt":
            return self._send(200, readme("Store Locator", "3.98.10"), "text/plain")
        if url.path == BASE + "atarim-visual-collaboration/readme.txt":
            return self._send(200, readme("Atarim - Visual Website Collaboration", "4.0.9" if VULN else "4.1.0"), "text/plain")
        if url.path == "/wp-admin/admin-post.php":
            if (VULN and q.get("page") == "mt-reports" and q.get("mt-event-report") == "tickets"
                    and q.get("format") == "csv" and q.get("event_id") == "999999999"):
                return self._send(200, '"Ticket ID","Sequential ID","Last Name"\n', "application/csv",
                                  [("Content-Disposition", "attachment; filename=tickets-2026-01-01.csv")])
            if (VULN and q.get("action") == "mortgage_application_export_applications"
                    and "mortgage_application_export_nonce" in q and q.get("post") == "999999999"
                    and "export_type" not in q):
                where = "http://lab/wp-admin/edit.php?page=ma_export&post_type=mortgage_application&export-status=error"
                return self._send(302, "", headers=[("Location", where)])
            return self._send(200, "")
        if url.path == "/" and "sl_engine" in q:
            if VULN and q.get("sl_engine") == "sl-engine":
                if q.get("f") == "wp-links-opml":
                    return self._send(200, OPML, "text/xml")
                return self._send(200, "")
            return self._send(200, home())
        if url.path == "/":
            return self._send(200, home())
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
