#!/usr/bin/env python3
"""WordPress mock for the anonymous-read checks of Welcart (CVE-2025-12979), Pretty Google Calendar
(CVE-2025-12898), SurveyFunnel (CVE-2025-13006), Devs CRM (CVE-2025-13092) and Kalium (CVE-2025-12895).

WPAR_MODE: vuln | patched | catchall (same bait whatever is asked) | other (plain WordPress).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPAR_MODE", "patched")
PREFIX = os.environ.get("WPAR_PREFIX", "")

XML = ('<?xml version="1.0" encoding="UTF-8"?>\n'
       '\t<usces>a:1:{s:9:"api_token";s:14:"NOCTIS_FAKE_PW";}</usces>\n'
       '\t<usces_management_status>a:0:{}</usces_management_status>\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, body):
        self._send(code, body, "application/json; charset=UTF-8")

    def _route(self, form):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        query = parse_qs(url.query)
        rest = query.get("rest_route", [""])[0]
        if MODE == "catchall":
            if self.command == "POST" and path == "/":
                return self._send(200, XML, "text/xml; charset=UTF-8")
            return self._json(200, "[]")
        if MODE == "other":
            return self._other(path, rest)
        vuln = MODE == "vuln"

        if self.command == "POST" and path == "/" and "usces_export" in form and vuln:
            return self._send(200, XML, "text/xml; charset=UTF-8")

        if self.command == "POST" and path == "/wp-admin/admin-ajax.php":
            if vuln and form.get("action") == ["pgcal_ajax_action"]:
                if os.environ.get("WPAR_NO_KEY"):
                    return self._json(200, "[]")
                return self._json(200, '{"google_api":"NOCTIS_FAKE_KEY","use_tooltip":"on"}')
            return self._send(400, "0")

        if rest == "/surveyfunnel/v2":
            return self._json(200, '{"namespace":"surveyfunnel\\/v2","routes":{}}')
        if rest.startswith("/surveyfunnel/v2/responses/"):
            if vuln:
                return self._json(200, "[]")
            return self._json(401, '{"code":"rest_forbidden","data":{"status":401}}')

        if rest == "/devs-crm/v1":
            return self._json(200, '{"namespace":"devs-crm\\/v1","routes":{}}')
        if rest == "/devs-crm/v1/attendances" and vuln:
            return self._json(200, "[]")

        if path == "/wp-content/themes/kalium/style.css":
            version = "3.29" if vuln else "3.30"
            return self._send(200, "/*\nTheme Name: Kalium\nAuthor: Laborator\nVersion: %s\n*/\n" % version, "text/css")

        if rest:
            return self._other(path, rest)
        return self._send(200, "<html><body>WordPress home</body></html>")

    def _other(self, path, rest):
        if rest:
            return self._json(404, '{"code":"rest_no_route","data":{"status":404}}')
        if path == "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        if path == "/":
            return self._send(200, "<html><body>WordPress home</body></html>")
        return self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._route(parse_qs(self.rfile.read(length).decode(errors="replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
