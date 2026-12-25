#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Pterodactyl /locales/locale.json. vuln: a ../ locale that stays valid returns the language strings;
# patched: the locale is rejected; catchall: the login strings are returned for any locale.
MODE = os.environ.get("PTERODACTYL_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/plain", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        url = self.path.split("?", 1)
        if url[0] != "/locales/locale.json" or len(url) != 2:
            return self._send(404, "not found")
        from urllib.parse import parse_qs
        q = parse_qs(url[1])
        loc, ns = q.get("locale", ["en"])[0], q.get("namespace", [""])[0]
        key = loc.replace("/", "\\/")
        strings = '{"failed":"No account matching those credentials could be found.","sign_in":"Sign In"}'
        if MODE == "patched" and not re.fullmatch(r"[a-z]{2}", loc):
            return self._send(422, '{"errors":[{"code":"ValidationException","detail":"The locale format is invalid."}]}', "application/json")
        found = MODE == "catchall" or loc in ("en", "../lang/en")
        self._send(200, '{"%s":{"%s":%s}}' % (key, ns, strings if found and ns == "auth" else "[]"), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
