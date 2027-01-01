#!/usr/bin/env python3
"""Mock for CVE-2025-14567 (Stock-Management-System), -14574 (weDocs), -14609 (Wise Analytics),
-14629 (Alchemist Ajax Upload) and -14633 (F70 Lead Document Download).

LOT_MODE: vuln | patched (access refused, newer readme) | absent (no such product) |
catchall (same reply to everything) |
lookalike (a theme registers aaiu_delete, no plugin readme) | versiononly (REST and admin-ajax hidden, readme readable).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
NOT_FOUND = '{"employee":["No employee found with this id."]}'
FORBIDDEN = '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}'
NO_ROUTE = '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}'

# slug: (readme title, vulnerable release, patched release)
PLUGINS = {
    "wedocs": ("weDocs: AI Powered Knowledge Base", "2.1.15", "2.1.16"),
    "wise-analytics": ("Wise Analytics", "1.1.9", "1.1.20"),
    "alchemist-ajax-upload": ("Alchemist Ajax Upload", "1.1", "1.2"),
    "f70-lead-document-download": ("F70 Lead Document Download", "1.4.4", "1.4.5"),
}
ACTIONS = ("aaiu_delete", "f70ldd_dl")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self, form):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        path = url.path
        if MODE == "catchall":
            if path.startswith("/api/"):
                self._send(422, NOT_FOUND)
            elif path == "/wp-admin/admin-ajax.php":
                self._send(200, "", "text/html")
            else:
                self._send(200, "[]")
            return
        if MODE == "absent":
            if path == "/wp-admin/admin-ajax.php":
                self._send(400, "0", "text/html")
            elif "rest_route" in query or path.startswith("/wp-json/"):
                self._send(404, NO_ROUTE)
            else:
                self._send(404, "Not found", "text/plain")
            return
        rest = query.get("rest_route", [path[len("/wp-json"):] if path.startswith("/wp-json/") else ""])[0]
        if path == "/api/employees" and self.command == "POST" and "employee_id" in form:
            if MODE == "vuln":
                self._send(422, NOT_FOUND)
            else:
                self._send(401, '{"message":"Unauthenticated."}')
        elif path.startswith("/api/"):
            self._send(500, "", "text/html")
        elif MODE == "versiononly" and (rest or path == "/wp-admin/admin-ajax.php"):
            self._send(403, "Forbidden", "text/plain")
        elif rest == "/wp/v2/docs/settings":
            if MODE == "vuln" and "data" not in query:
                self._send(200, "[]")
            else:
                self._send(401, FORBIDDEN)
        elif rest == "/wise-analytics/v1/report":
            if MODE == "vuln":
                self._send(404, '{"code":"invalid_report","message":"Invalid report","data":{"status":404}}')
            else:
                self._send(401, FORBIDDEN)
        elif rest:
            self._send(404, NO_ROUTE)
        elif path == "/wp-admin/admin-ajax.php":
            action = (form.get("action") or query.get("action") or [""])[0]
            if action not in ACTIONS:
                self._send(400, "0", "text/html")
            elif MODE == "patched":
                self._send(403, "-1", "text/html")
            elif action == "aaiu_delete" and form.get("attach_id") != ["0"]:
                self._send(500, "unexpected media id", "text/html")
            else:
                self._send(200, "", "text/html")
        elif MODE != "lookalike" and path.startswith("/wp-content/plugins/") and path.endswith("/readme.txt"):
            entry = PLUGINS.get(path.split("/")[3])
            if entry:
                title, vuln, fixed = entry
                version = fixed if MODE == "patched" else vuln
                self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
            else:
                self._send(404, "Not found", "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
