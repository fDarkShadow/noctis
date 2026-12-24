#!/usr/bin/env python3
# Mock for CVE-2017-20260..20264, selected by MOCK. It "evaluates" only the two values the tests send.
import os
import re
from html import escape
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT714_MODE", "patched") == "vuln"
MOCK = os.environ.get("MOCK", "focalpoint")
MODE = os.environ.get("MODE", "")
XPATH = re.compile(r"^0 OR EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)$")
# Required parameters and the injected one.
ROUTES = {
    "pricealert": ({"option": "com_price_alert", "view": "subscribeajax", "task": "pricealert_ajax"}, "product_id"),
    "bargain": ({"option": "com_pazzari_vm3"}, "product_id"),
    "ajaxquiz": ({"option": "com_ajaxquiz", "view": "ajaxquiz"}, "cid"),
    "sponsorwall": ({"option": "com_sponsorwall", "task": "click"}, "wallid"),
    "focalpoint": ({"option": "com_focalpoint", "view": "location"}, "id"),
}
MANIFEST = ('<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" version="3.0.0" method="upgrade">\n'
            '<name>FocalPoint</name>\n<version>%s</version>\n</extension>\n')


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

    def _error(self, text):
        self._send(500, "<title>Error: %s</title><p>%s</p>" % ((escape(text).replace("&#x27;", "&#039;"),) * 2))

    def do_GET(self):
        url = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if MODE == "reflect":
            return self._send(500, "<p>Database error near " + escape(self.path) + " " + escape(str(params)) + "</p>")
        if MOCK == "focalpoint" and url.path == "/administrator/components/com_focalpoint/focalpoint.xml":
            # 1.2.4 is only outside the advisory range: the public 1.2.4 to 1.2.7 packages keep the query.
            return self._send(200, MANIFEST % ("1.2.3" if VULN else "1.2.4"), "application/xml")
        required, name = ROUTES[MOCK]
        if url.path != "/index.php" or any(params.get(k) != v for k, v in required.items()) or name not in params:
            return self._send(404, "<p>Not found</p>")
        if MOCK == "bargain" and params.get("view") not in ("brainy", "alice"):
            return self._send(404, "<p>View not found</p>")
        value = params[name]
        if MODE == "cmd":  # Joomla's default input filter
            value = re.sub(r"[^A-Za-z0-9_.\-]", "", value)
        if VULN and MODE != "noerror":
            m = XPATH.match(value)
            if m:
                return self._error("XPATH syntax error: '~%d'" % (int(m[1]) * int(m[2])))
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
                return self._error("Unknown column '%s' in 'WHERE'" % value)
        self._send(200, "<p>No results</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
