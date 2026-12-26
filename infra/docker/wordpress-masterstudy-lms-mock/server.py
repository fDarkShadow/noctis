#!/usr/bin/env python3
"""WordPress with MasterStudy LMS. MS_SITE = <version>[-pro|-noajax|-subdir], "other" or "catchall"."""
import json
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

SITE = os.environ.get("MS_SITE", "3.3.4")
VERSION = SITE.split("-")[0]
PRO = SITE.endswith("-pro")
NOAJAX = SITE.endswith("-noajax")  # token and readme readable, admin-ajax.php blocked
CORE = "/wordpress" if SITE.endswith("-subdir") else ""  # WordPress core in a sub-directory, site at /
PLUGIN = "/wp-content/plugins/masterstudy-lms-learning-management-system"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links for mock</title></head><body></body></opml>\n'
NONCES = {"load_modal": "1c0b5fce28", "load_content": "81ac9766e0"}


def version_tuple(v):
    return tuple(int(x) for x in v.split("."))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ajax(self, query):
        action = query.get("action", [""])[0]
        kind, param, key, depth, fixed = {
            "stm_lms_load_modal": ("load_modal", "modal", "modal", 6, "3.3.1"),
            "stm_lms_load_content": ("load_content", "template", "content", 5, "3.3.4"),
        }.get(action, (None, None, None, 0, "0"))
        if kind is None or query.get("nonce", [""])[0] != NONCES[kind]:
            return self._send(403, "-1")
        value = query.get(param, [""])[0]
        out = ""
        if version_tuple(VERSION) < version_tuple(fixed):
            base = "/srv/wp/wp-content/plugins/ms/_core/stm-lms-templates"
            if param == "modal":
                base += "/modals"
            if posixpath.normpath(f"{base}/{value}") == "/srv/wp/wp-links-opml" and value.count("../") == depth:
                out = OPML
        elif param == "template":
            out = '<div class="stm-lms-course-no-result">No courses found.</div>'
        self._send(200, json.dumps({key: out}, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        if SITE == "catchall":
            return self._send(200, 'var stm_lms_nonces = {"load_modal":"1c0b5fce28","load_content":"81ac9766e0"};\n'
                              + json.dumps({"modal": OPML, "content": OPML}, separators=(",", ":")).replace("/", "\\/"))
        if SITE == "other":
            return self._send(200 if url.path == "/" else 404, "<html><title>Just another site</title></html>")
        if url.path == "/":
            html = "<html><head><script>var stm_lms_nonces = %s;</script></head>" % json.dumps(NONCES, separators=(",", ":"))
            if CORE:
                html += "<script>var stm_lms_ajaxurl = 'http://mock.invalid%s/wp-admin/admin-ajax.php';</script>" % CORE
            if PRO:
                html += f'<link href="{PLUGIN}-pro/assets/css/main.css?ver=4.3.0" rel="stylesheet">'
            return self._send(200, html + "<body>Courses</body></html>")
        if url.path == CORE + PLUGIN + "/readme.txt":
            return self._send(200, f"=== MasterStudy LMS WordPress Plugin - for Online Courses ===\nStable tag: {VERSION}\n", "text/plain")
        if url.path == CORE + "/wp-admin/admin-ajax.php":
            if NOAJAX:
                return self._send(403, "Forbidden")
            return self._ajax(parse_qs(url.query))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
