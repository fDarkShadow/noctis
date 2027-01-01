#!/usr/bin/env python3
"""WordPress mock for four plugins reachable without authentication. Every record is fake.

WPL_APP     chamber (CVE-2025-13414), fe (CVE-2025-13419), ssp (CVE-2025-13494), feedback (CVE-2025-13528)
WPL_MODE    vuln | patched | other, plus per application:
            fe: inactive (route not registered), blocked (REST API refused), catchall,
                noroute and oldblocked (release older than the route, REST open or refused)
            ssp: nolog (log absent, readme only)
            feedback: catchall
WPL_PREFIX  sub-directory WordPress is installed in, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("WPL_APP", "")
MODE = os.environ.get("WPL_MODE", "patched")
PREFIX = os.environ.get("WPL_PREFIX", "")

LOG = ("2026-01-01 00:00:00 | PHP E_WARNING (2): Undefined variable $x in /var/www/html/wp-content/themes/t/f.php:3"
       " | URL=http://example.test/ | IP=192.0.2.1 | UA=mock | UID=0\n")
CSV = '\ufeff"Business Name",Description,Category,"Membership Level"\n"Mock Business",,,\n'
ENTRIES = '[{"id":"1","opinion":"1","comment":"mock","email":"mock@example.test","date_in":"2026-01-01 00:00:00"}]'
ROUTES = r'{"namespace":"bfe\/v1","routes":{"\/bfe\/v1\/revert":{"namespace":"bfe\/v1","methods":["DELETE"]}}}'


def readme(name, version):
    return "=== %s ===\nContributors: noctis\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (
        name, version, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode(errors="replace") if length else ""
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        getattr(self, "_" + APP)(path, query, body)

    do_GET = do_POST = do_DELETE = _handle

    def _chamber(self, path, query, body):
        if path != "/wp-admin/admin-post.php" or self.command != "POST" or MODE == "other":
            return self._send(404, "Not found")
        if MODE == "vuln" and "cdash_export=cdash_do_export" in body:
            return self._send(200, CSV, "text/csv;charset=UTF-8",
                              [("Content-Disposition", "attachment; filename=chamber-dashboard-export.csv")])
        self._send(200)

    def _feedback(self, path, query, body):
        if MODE == "catchall":
            return self._send(200, "[]", "application/json", [("Content-Disposition", "attachment; filename=export.json")])
        if path != "/wp-admin/admin-post.php" or MODE == "other":
            return self._send(404, "Not found")
        if MODE == "vuln" and query.get("export_data") == ["1"] and query.get("export_type") == ["json"]:
            return self._send(200, ENTRIES, "application/download",
                              [("Content-Disposition", "attachment; filename=Feedback-2026-01-01.json")])
        self._send(200)

    def _fe(self, path, query, body):
        json_ct = "application/json; charset=UTF-8"
        if MODE == "catchall":
            return self._send(200, "", json_ct)
        if path == "/wp-content/plugins/front-editor/readme.txt":
            if MODE == "other":
                return self._send(200, readme("Another Plugin", "1.0"), "text/plain")
            version = {"patched": "5.0.1", "noroute": "4.0.4", "oldblocked": "4.0.4"}.get(MODE, "5.0.0")
            return self._send(200, readme("Guest posting / Frontend Posting / Front Editor – WP Front User Submit",
                                          version), "text/plain; charset=UTF-8")
        route = query.get("rest_route", [""])[0]
        if path != "/" or not route:
            return self._send(404, "Not found")
        if MODE in ("blocked", "oldblocked"):
            return self._send(401, '{"code":"rest_disabled","data":{"status":401}}', json_ct)
        if MODE in ("inactive", "other"):
            return self._send(404, '{"code":"rest_no_route","data":{"status":404}}', json_ct)
        if MODE == "noroute" and route == "/bfe/v1":
            return self._send(200, ROUTES.replace("revert", "form"), json_ct)
        if route == "/bfe/v1" and self.command == "GET":
            return self._send(200, ROUTES, json_ct)
        if route == "/bfe/v1/revert" and self.command == "DELETE":
            # the released code only deletes when the body reads as a non-zero attachment number
            if MODE == "vuln" and not body.strip().isdigit():
                return self._send(200, "", json_ct)
            return self._send(400, '{"code":"invalid_id","message":"Invalid attachment ID.","data":{"status":400}}',
                              json_ct)
        self._send(404, "Not found")

    def _ssp(self, path, query, body):
        if path == "/wp-content/uploads/ssp-debug/ssp-debug.log":
            if MODE == "vuln":
                return self._send(200, LOG, "text/plain")
            if MODE == "patched":
                return self._send(403, "Forbidden")
            return self._send(404, "Not found")
        if path == "/wp-content/plugins/ssp-debugging/readme.txt":
            name = "Another Plugin" if MODE == "other" else "SSP Debug"
            return self._send(200, readme(name, "1.0.0"), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
