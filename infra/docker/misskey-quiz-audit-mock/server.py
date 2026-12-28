#!/usr/bin/env python3
"""Mock for CVE-2024-52592 (Misskey), -53708 (AI Quiz), -53768 (Content Audit Exporter),
-53795 (Church Admin) and -53819 (Sprout Invoices).

MOCK_PRODUCT  misskey | quiz | audit | church | sprout
MOCK_MODE     vuln | patched | other (another product) | catchall (same page everywhere)
              quiz: blocked (admin-ajax refused)   audit: noindex (no directory listing),
              stale (listing shows a file the server refuses to serve)
MOCK_VERSION  announced version (default: the last affected one, or the fixed one)
MOCK_PREFIX   optional install directory, e.g. /blog
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "quiz")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
VERSIONS = {
    "misskey": ("2024.11.0-alpha.2", "2024.11.0-alpha.3"),
    "quiz": ("1.1", "1.2"),
    "audit": ("1.2", "1.3.0"),
    "church": ("5.0.8", "5.0.9"),
    "sprout": ("20.8.0", "20.8.1"),
}
VERSION = os.environ.get("MOCK_VERSION") or VERSIONS[PRODUCT][1 if MODE == "patched" else 0]
PLUGINS = {
    "quiz": ("ai-quiz", "AI Quiz | Quiz Maker"),
    "audit": ("content-audit-exporter", "Content Audit Exporter"),
    "church": ("church-admin", "Church Admin"),
    "sprout": ("sprout-invoices", "Client Invoicing by Sprout Invoices - Easy Estimates and Invoices for WordPress"),
}
AUDITS = "/wp-content/uploads/content-audits/"
FILE = "content-audit-2026-12-7-11-18-PM.xlsx"
QUIZ_OK = '{"exito":true,"question":null}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _route(self, form):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            return self._send(200, QUIZ_OK, "application/json")
        if not path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if PRODUCT == "misskey":
            if path in ("/nodeinfo/2.1", "/nodeinfo/2.0"):
                name = "sharkey" if MODE == "other" else "misskey"
                doc = {"version": path[-3:], "software": {"name": name, "version": VERSION}}
                return self._send(200, json.dumps(doc), "application/json")
            return self._send(404, "Not found")
        slug, title = PLUGINS[PRODUCT]
        if MODE == "other":
            title = "Another Plugin"
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            readme = f"=== {title} ===\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* notes\n"
            return self._send(200, readme)
        if PRODUCT == "quiz" and path == "/wp-admin/admin-ajax.php" and self.command == "POST":
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            action = form.get("action", [""])[0]
            if MODE == "vuln" and action == "ai_quiz_update_question":
                # Only the row that cannot exist is accepted: a probe aimed elsewhere fails the test.
                ids = form.get("question[id]", []) + form.get("question[options][0][id]", [])
                if ids == ["-1", "-1"]:
                    return self._send(200, QUIZ_OK, "application/json")
            return self._send(400, "0", "text/html")
        if PRODUCT == "audit" and path == AUDITS:
            if MODE in ("vuln", "stale"):
                page = (f"<html><head><title>Index of {PREFIX}{AUDITS[:-1]}</title></head><body>"
                        f'<h1>Index of {PREFIX}{AUDITS[:-1]}</h1><a href="{FILE}">{FILE}</a></body></html>')
                return self._send(200, page, "text/html")
            return self._send(403, "Forbidden")
        if PRODUCT == "audit" and path == AUDITS + FILE and MODE == "vuln":
            return self._send(200, "PK mock spreadsheet", "application/octet-stream")
        return self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_HEAD(self):
        self._route({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._route(parse_qs(self.rfile.read(length).decode("latin-1")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
