#!/usr/bin/env python3
"""JetFormBuilder mock for CVE-2026-12793 (replies copied from real 3.6.2, 3.6.2.1 and 3.6.3).

JFB_MODE: vuln (3.6.2.1), patched (3.6.3), noform (affected, no page embeds a form), subpage
(affected, the form is on a linked page only), backport (affected readme, fixed handler), other.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JFB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("latin-1")).items()}

    def do_GET(self):
        path = urlsplit(self.path).path
        form = ('<script>window.JetFormBuilderSettings = {"ajaxurl":"/?k3yA=v4lB&method=ajax",'
                '"gfb_request_args_key":"k3yA","gfb_request_args_value":"v4lB"};</script>')
        if path == "/":
            if MODE == "noform":
                self._send(200, "<html><body>Home</body></html>")
            elif MODE == "subpage":
                self._send(200, '<html><body><a href="/contact/">Contact</a></body></html>')
            else:
                self._send(200, "<html><body>" + form + "</body></html>")
        elif path == "/contact/" and MODE == "subpage":
            self._send(200, "<html><body>" + "<p>x</p>" * 8000 + form + "</body></html>")
        elif path == "/wp-content/plugins/jetformbuilder/readme.txt":
            title = "Another Form Plugin" if MODE == "other" else "JetFormBuilder &#8212; Dynamic Blocks Form Builder"
            version = "3.6.3" if MODE == "patched" else "3.6.2.1"
            self._send(200, "=== " + title + " ===\nStable tag: " + version + "\n", "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self._form()
        query = parse_qs(urlsplit(self.path).query)
        if query.get("k3yA") != ["v4lB"] or data.get("_jet_engine_booking_form_id") != "999999999" or MODE == "other":
            self._send(200, "<html><body>Home</body></html>")
            return
        ok = MODE not in ("patched", "backport")
        status = "success" if ok else "failed"
        message = "Form successfully submitted." if ok else "failed"
        self._send(200, ('{' + ('' if ok else '"reload":true,') + '"status":"%s","message":"<div class=\\"jet-form-builder-message '
                         'jet-form-builder-message--%s\\">%s<\\/div>"}') % (status, "success" if ok else "error", message),
                   "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
