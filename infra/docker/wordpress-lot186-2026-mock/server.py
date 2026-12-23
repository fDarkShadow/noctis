#!/usr/bin/env python3
"""Mock for CVE-2026-15896 (Super Forms), -97637 (JSON API Auth), -92820 (Ninja Forms File Uploads)
and -93367 (Visitors Traffic Real Time Statistics Pro).

MOCK = super | jsonauth | ninja | visitors. MODE:
  vuln / patched / other (another product) for all of them;
  super: nodir (vulnerable, upload directory absent: the file cannot be read), catchall (every URL returns passwd),
  winini (Windows host), subdir (WordPress under /wordpress);  jsonauth: parent (patched JSON API, old Auth), catchall (every request answers valid:false);
  ninja / visitors: lag (stale readme tag) / readme (version only in the readme).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MOCK = os.environ.get("MOCK", "super")
MODE = os.environ.get("MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
REFUSE = ('{"status":"error","error":"You must include a \'cookie\' authentication cookie. '
          'Use the `create_auth_cookie` Auth API method."}')
INVALID = '{"status":"ok","valid":false}'
CACHE = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        {"super": self.super_forms, "jsonauth": self.json_auth,
         "ninja": self.ninja, "visitors": self.visitors}[MOCK](url.path, parse_qs(url.query))

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        url = urlsplit(self.path)
        if MOCK != "jsonauth" or MODE == "other" or "validate_auth_cookie" not in self.path:
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, '{"status":"error","error":"HTTPS is required for authentication requests."}')
        if not parse_qs(body).get("cookie"):
            return self._send(200, REFUSE, "application/json")
        if MODE == "vuln":
            CACHE[url.query] = INVALID
        self._send(200, INVALID, "application/json")

    def super_forms(self, path, q):
        if MODE == "catchall":
            return self._send(200, "renstillmann.github.io/super-forms\n" + PASSWD, "text/plain")
        if MODE == "other":
            return self._send(200, "<html><body>Another site</body></html>") if path == "/" else self._send(404, "Not found")
        version = "6.3.317" if MODE == "patched" else "6.3.316"
        prefix = ""
        if MODE == "subdir":
            prefix = "/wordpress"
            if path == "/":
                return self._send(200, '<script src="/wordpress/wp-content/plugins/super-forms/assets/js/common.js?ver=6.3.316"></script>')
            if not path.startswith(prefix):
                return self._send(404, "Not found")
            path = path[len(prefix):]
        if "sfgtfi" in q:
            name = q["sfgtfi"][0]
            if MODE in ("vuln", "winini", "subdir") and name.startswith("../"):
                if MODE in ("vuln", "subdir") and name.endswith("/etc/passwd"):
                    return self._send(200, PASSWD, "text/plain")
                if MODE == "winini" and name.endswith("/windows/win.ini"):
                    return self._send(200, WININI, "text/plain")
            return self._send(404, "")
        if path == "/wp-content/plugins/super-forms/changelog.txt":
            return self._send(200, "You can find changelog on the following Git Page:\n"
                              "https://renstillmann.github.io/super-forms/#/changelog", "text/plain")
        if path == "/" and not prefix:
            return self._send(200, '<html><head><meta name="generator" content="WordPress 6.8.3" />'
                              '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.8.3">'
                              '<script src="/wp-content/plugins/super-forms/assets/js/common.js?ver=%s"></script>'
                              "</head></html>" % version)
        self._send(404, "Not found")

    def json_auth(self, path, q):
        url = urlsplit(self.path)
        if MODE == "other" or "validate_auth_cookie" not in self.path:
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._send(200, REFUSE + INVALID, "application/json")
        if MODE == "patched":
            return self._send(403, '{"status":"error","error":"HTTPS is required for authentication requests."}')
        self._send(200, CACHE.get(url.query, REFUSE), "application/json")

    def ninja(self, path, q):
        title = "Some Other Plugin" if MODE == "other" else "Ninja Forms - File Uploads Extension"
        version = "3.3.35" if MODE == "patched" else "3.3.34"
        if path != "/wp-content/plugins/ninja-forms-uploads/readme.txt":
            return self._send(404, "Not found")
        notes = "3.3.35" if MODE == "lag" else version
        self._send(200, "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release\n" % (title, version, notes),
                   "text/plain; charset=utf-8")

    def visitors(self, path, q):
        slug = "visitors-traffic-real-time-statistics-pro"
        if MODE == "other":
            slug = "visitors-traffic-real-time-statistics"
        version = "11.23" if MODE == "patched" else "11.22"
        if path == "/":
            tag = "" if MODE == "readme" else \
                '<script src="/wp-content/plugins/%s/js/front.js?ver=%s" id="ahc_front_js-js"></script>' % (slug, version)
            return self._send(200, '<html><head><meta name="generator" content="WordPress 6.8.3" />%s</head></html>' % tag)
        if path == "/wp-content/plugins/%s/readme.txt" % slug and MODE == "readme":
            return self._send(200, "=== Visitors Traffic Real Time Statistics PRO ===\nStable tag: 11.22\n", "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
