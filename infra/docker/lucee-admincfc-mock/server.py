#!/usr/bin/env python3
"""Lucee Admin.cfc invoke() mock (CVE-2026-157914), replies modelled on lucee/lucee 5.4.3.16 and 5.4.4.38.

MOCK_VARIANT=catchall answers every POST with 200 and an unrelated JSON document.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LUCEE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _error(self, message):
        self._send(500, "<title>Lucee 5.4 Error (expression)</title><table><tr><td class=\"label\">Message</td>"
                        "<td>%s</td></tr></table>" % message)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        u = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, '{"COLUMNS":["id","version","name"],"DATA":[]}', "application/json;charset=UTF-8")
        if u.path.lower() != "/lucee/admin.cfc" or "method=invoke" not in u.query:
            return self._send(404, "Page not found")
        try:
            args = json.loads(form["argumentCollection"][0])
            action = args["attributeCollection"]["action"]
            password = args["password"]
        except (KeyError, ValueError, TypeError):
            return self._error("missing argument")
        if not password.startswith("#"):
            return self._error("Index 6 out of bounds for length 6")
        if not VULN:
            return self._error("Cannot access, no password is defined")
        if action != "getextensions":
            return self._error("action not handled by the mock")
        cols = ["id", "version", "name", "symbolicName", "type", "description", "image", "releaseType", "trial",
                "categories", "startBundles", "bundles", "flds", "tlds", "tags", "functions", "contexts",
                "webcontexts", "config", "applications", "components", "plugins", "eventGateways", "archives"]
        return self._send(200, json.dumps({"COLUMNS": cols, "DATA": []}, separators=(",", ":")),
                          "application/json;charset=UTF-8")

    def do_GET(self):
        self._send(404, "Page not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
