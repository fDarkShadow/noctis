#!/usr/bin/env python3
"""Dezdy password form, blu Logistics AJAX action and readmes of five closed plugins (CVE-2025-23590 to -23594).

DB_MODE  vuln:    request values are written back unescaped, the released readmes are served.
         patched: values are HTML-encoded and every readme announces 9.0.
         echo:    every request is echoed back (a server that reflects everything).
         readme:  only the released readmes, no form and no AJAX action.
         file:    the released readmes and blu-terminal-ajax.php (plugin installed, not set up).
         slug:    no REST page list; the Dezdy page answers on /forget-password/ only.
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DB_MODE", "patched")
READMES = {'dezdy-mcommerce': ('=== Dezdy ===\r\nContributors: dezdy\r\nStable tag: \r\nLicense: GPLv2\r\n', 'readme.txt'), 'blu-logistics': ('\ufeff=== blu Logistics ===\r\nContributors: Blu Logistics Pte. Ltd\r\nStable tag: 1.0\r\n', 'readme.txt'), 'dforms': ('=== dForms ===\r\nContributors: animexxx\r\nStable tag: 1.0\r\n', 'readme.txt'), 'emailpress': ('=== EmailPress ===\r\nContributors: kvvaradha\r\nTested up to: 4.7\r\nLicense: GPL\r\n', 'readme.txt'), 'location-piker': ('=== Google Map With Fancybox ===\r\n\r\nContributors: Uzzal Mondal\r\nStable tag: 4.2\r\n', 'README.txt')}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "echo":
            values = " ".join(v for vs in query.values() for v in vs)
            return self._send(200, "<html><body>" + self.path + " " + values + "</body></html>")
        for slug, (text, name) in READMES.items():
            if url.path == f"/wp-content/plugins/{slug}/{name}":
                if MODE == "patched":
                    head = text.split("\r\n")[0]
                    text = head + "\r\nStable tag: 9.0\r\n"
                return self._send(200, text, "text/plain")
        if MODE == "readme":
            return self._send(404, "Not found", "text/plain")
        if url.path == "/wp-content/plugins/blu-logistics/blu-terminal-ajax.php" and MODE != "slug":
            location = query.get("location", [""])[0]
            if MODE == "patched":
                location = html.escape(location)
            return self._send(200, '<p class="selected_address">' + location + "<br></p>")
        if MODE == "file":
            return self._send(404, "Not found", "text/plain")
        host = self.headers.get("Host")
        if url.path == "/wp-json/wp/v2/pages" and query.get("search") == ["dedzy_forgetpwd"] and MODE != "slug":
            link = f"http://{host}/?page_id=13".replace("/", "\\/")
            return self._send(200, '[{"link":"' + link + '"}]', "application/json")
        page = url.path == "/forget-password/" if MODE == "slug" else url.path == "/" and query.get("page_id") == ["13"]
        if page and "step" in query:
            email = query.get("email", [""])[0]
            email = email.replace('"', '\\"') if MODE != "patched" else html.escape(email)
            return self._send(200, "<input type='hidden' name='changemail' value=\"" + email + "\">")
        if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["blsm_change_address"]:
            location = parse_qs(query.get("data", [""])[0]).get("location", [""])[0]
            if MODE != "vuln":
                location = html.escape(location)
            label = '<p class="selected_address">' + location + "<br></p>"
            return self._send(200, "\ufeff" + json.dumps({"label": label}).replace("/", "\\/"))
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
