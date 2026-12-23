#!/usr/bin/env python3
"""WordPress with WPCargo Track & Trace (CVE-2026-12713) and Events Manager (CVE-2026-18050).

WPCE_MODE     vuln | patched: WPCargo 8.0.3 / Events Manager 7.3.1, or 8.0.4 / 7.4
WPCE_PREFIX   optional directory WordPress lives under (default "")
WPCE_FORM     "0": no page carries the tracking form (version fallback)
WPCE_EM_API   "0": the Events Manager REST route is blocked (version fallback); "absent": the
              route does not exist (plugin deactivated)
WPCE_SEARCH   "0": the REST page search returns nothing, the form is at /track/
WPCE_PLAIN    "1": plain permalinks, the form page is /?page_id=7
WPCE_INJECT   "0": the form does not react to the injection (filtered), version unchanged
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WPCE_MODE", "patched") == "vuln"
PREFIX = os.environ.get("WPCE_PREFIX", "")
FORM = os.environ.get("WPCE_FORM", "1") == "1"
EM_API = os.environ.get("WPCE_EM_API", "1")
SEARCH = os.environ.get("WPCE_SEARCH", "1") == "1"
PLAIN = os.environ.get("WPCE_PLAIN", "0") == "1"
INJECT = os.environ.get("WPCE_INJECT", "1") == "1"
VERSIONS = {"wpcargo": ("WPCargo Track & Trace", "8.0.3" if VULN else "8.0.4"),
            "events-manager": ("Events Manager", "7.3.1" if VULN else "7.4")}
NO_RESULT = '<h3 style="color: red !important; text-align:center;margin-bottom:0;padding:12px;">No results found!</h3>'


def page(value):
    # the plugin url-decodes the value a second time, then puts it into an IN ('...') list
    decoded = unquote(value)
    row = VULN and INJECT and decoded.endswith("') AND 1=0 UNION SELECT 0-- -")
    result = "<div>Print Track Result</div>" if row else NO_RESULT
    wrapper = '<div id="wpcargo-result-wrapper">%s</div>' % result if value else ""
    return ('<html><body><form method="post" name="wpcargo-track-form">'
            '<input type="text" name="wpcargo_tracking_number"></form>%s</body></html>' % wrapper)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        route = query.get("rest_route", [""])[0]
        if path.startswith("/wp-json/"):
            route = path[len("/wp-json"):]
        if route == "/wp/v2/pages":
            host = self.headers.get("Host", "localhost")
            page_path = "/?page_id=7" if PLAIN else "/shipments/"
            link = "http://%s%s%s" % (host, PREFIX, page_path)
            return self._json(200, [{"link": link}] if FORM and SEARCH else [])
        if route == "/events-manager/v1/uploads":
            if EM_API == "absent":
                return self._json(404, {"code": "rest_no_route"})
            if EM_API == "0":
                return self._json(401, {"code": "rest_disabled"})
            if VULN:
                return self._json(404, {"success": False, "error": "File not found."})
            return self._json(403, {"success": False, "error": "Invalid nonce."})
        if route:
            return self._json(404, {"code": "rest_no_route"})
        form_path = "/shipments/" if SEARCH else "/track/"
        if PLAIN:
            is_form = path == "/" and query.get("page_id") == ["7"]
        else:
            is_form = path == form_path
        if is_form and FORM:
            return self._send(200, page(query.get("wpcargo_tracking_number", [""])[0]))
        for slug, (name, version) in VERSIONS.items():
            if path == "/wp-content/plugins/%s/readme.txt" % slug:
                return self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n== %s ==\n* Release.\n"
                                  % (name, version, version), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
