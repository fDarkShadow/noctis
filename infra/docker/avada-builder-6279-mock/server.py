#!/usr/bin/env python3
"""Avada Builder mock (CVE-2026-6279).

AVADA_MODE: vuln (3.15.2, render_logics reaches call_user_func), vuln_nosystem (shell disabled: only printf runs),
vuln_nonce_hidden (no page prints the nonce), vuln_pot (readme removed, version only in the .pot), patched (3.15.3,
function allowlist), patched_stale_pot (patched readme, .pot still announces 3.15.2), echo (other site that reflects the decoded payload).
AVADA_PREFIX: sub-directory WordPress is installed in (e.g. /wordpress).
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AVADA_MODE", "patched")
PREFIX = os.environ.get("AVADA_PREFIX", "")
VERSION = "3.15.3" if MODE.startswith("patched") else "3.15.2"
NONCE = "9f3c2a71bd"


def run(function, args):
    """What call_user_func() would print."""
    if function == "system" and MODE != "vuln_nosystem":
        m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", args)
        return "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2))) if m else ""
    if function == "printf":
        return args.replace("%%", "%")
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return parse_qs(self.rfile.read(n).decode("utf-8", "replace"))

    def do_GET(self):
        path = urlsplit(self.path).path
        if not path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = path[len(PREFIX):] or "/"
        plugin = "/wp-content/plugins/fusion-builder"
        if path == "/":
            return self._send(200, '<html><body><a href="%s/blog-cards/">Blog</a></body></html>' % PREFIX)
        if path == "/blog-cards/":
            var = "" if MODE in ("vuln_nonce_hidden", "vuln_pot") else (
                'var fusionPostCardsVars = {"ajax_load":"1","nonce":"%s"};' % NONCE)
            return self._send(200, '<html><head><script src="http://%s%s/wp-includes/js/jquery.js"></script></head>'
                              "<body><script>%s</script></body></html>" % (self.headers.get("Host"), PREFIX, var))
        if path == plugin + "/readme.txt" and MODE not in ("vuln_pot", "echo"):
            return self._send(200, "=== Avada Builder ===\nStable tag: %s\n" % VERSION, "text/plain")
        if path == plugin + "/languages/fusion-builder.pot" and MODE != "echo":
            return self._send(200, 'msgid ""\nmsgstr ""\n"Project-Id-Version: Avada Builder %s\\n"\n' % ("3.15.2" if MODE == "patched_stale_pot" else VERSION), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        form = {k: v[0] for k, v in self._form().items()}
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        try:
            logic = json.loads(base64.b64decode(form.get("render_logics", "")))
        except ValueError:
            logic = {}
        if MODE == "echo":
            return self._send(200, "You sent: " + json.dumps(logic))
        if form.get("action") != "fusion_get_widget_markup" or form.get("fusion_load_nonce") != NONCE:
            return self._send(403, "-1")
        out = ""
        if not MODE.startswith("patched") and logic.get("type") == "wp_conditional_tags":
            value = logic.get("value", {})
            out = run(value.get("function"), value.get("args", ""))
        self._send(200, out + '<div class="widget widget_recent_entries"></div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
