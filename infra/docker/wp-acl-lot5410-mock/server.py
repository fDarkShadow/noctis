#!/usr/bin/env python3
"""Mock for CVE-2024-56006 (Jetpack Debug Tools), CVE-2024-55993 (Job Board Manager) and CVE-2024-55999 (XML
Multilanguage Sitemap Generator).

MOCK_PRODUCT picks the plugin, MOCK_MODE the behaviour (default: vuln or patched, from MOCK_DEFAULT).
Replies follow what a local WordPress 6.7 returned."""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "jetpack")
MODE = os.environ.get("MOCK_MODE") or os.environ.get("MOCK_DEFAULT", "patched")

ROUTES = {"/jetpack-debug/mocker": ["GET"], "/jetpack-debug/cookie-state": ["POST", "PUT", "PATCH"]}
JBM_README = "/wp-content/plugins/job-board-manager/readme.txt"
XMG_README = "/wp-content/plugins/xml-multilanguage-sitemap-generator/readme.txt"
CHANGELOG = "/wp-content/plugins/jetpack-debug-helper/CHANGELOG.md"


def changelog(version):
    return ("# Changelog\n\n## [" + version + "] - 2024-05-20\n### Changed\n- Updates.\n\n## [1.4.0] - 2023-01-01\n\n"
            "[" + version + "]: https://github.com/Automattic/jetpack-debug-helper/compare/v1.4.0...v" + version + "\n")


def readme(title, version):
    return "=== " + title + " ===\nStable tag: " + version + "\n\n== Changelog ==\n= " + version + " =\n* Fixes\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html><body>Another site</body></html>")
        if PRODUCT == "jetpack" and path == CHANGELOG:
            return self._send(200, changelog("2.0.0" if MODE in ("vuln", "nomodule") else "2.0.1"), "text/markdown")
        if PRODUCT == "jobboard" and path == JBM_README:
            version = "2.1.61" if MODE in ("vuln", "noajax") else "2.1.62"
            return self._send(200, readme("Job Board Manager", version), "text/plain")
        if PRODUCT == "sitemap" and path == XMG_README:
            version = "2.0.6" if MODE == "vuln" else "2.0.7"
            return self._send(200, readme("XML Multilanguage Sitemap Generator", version), "text/plain")
        return self._send(404, "Not found")

    def do_OPTIONS(self):
        route = parse_qs(urlsplit(self.path).query).get("rest_route", [""])[0]
        if PRODUCT != "jetpack" or MODE in ("other", "nomodule") or route not in ROUTES:
            return self._send(200, "<html><body>Another site</body></html>")
        methods = ROUTES[route]
        headers = [("Allow", ", ".join(methods))] if MODE == "vuln" else []
        body = json.dumps({"namespace": "jetpack-debug", "methods": methods}, separators=(",", ":"))
        return self._send(200, body, "application/json", headers)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
        if MODE == "catchall":
            return self._send(200, urlsplit(self.path).query + str(form))
        action = form.get("action", [""])[0]
        if (PRODUCT == "jobboard" and MODE == "vuln" and urlsplit(self.path).path == "/wp-admin/admin-ajax.php"
                and action == "job_bm_ajax_post_id_serialize"):
            value = form.get("attachment_id", [""])[0]
            return self._send(200, 'a:1:{i:0;s:%d:"%s";}' % (len(value), value))
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
