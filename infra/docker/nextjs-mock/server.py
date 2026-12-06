#!/usr/bin/env python3
"""Mock Next.js server — CVE-2025-29927 (x-middleware-subrequest middleware bypass).

Reproduces the real runtime behaviour checked on next 12.1.6 / 12.2.6 / 13.5.6 /
15.2.2 / 15.2.3: middleware redirects /dashboard to /login (307, no
X-Powered-By on the redirect) and answers 401 on /admin; rendered pages carry
X-Powered-By: Next.js, /_next/static/ assets and __NEXT_DATA__.

NEXTJS_MODE:
  vuln         15.2.2, root middleware.ts: skipped when the header value lists
               "middleware" at least 5 times (MAX_RECURSION_DEPTH counter)
  vuln_src     same, middleware in src/ ("src/middleware" x5)
  vuln_legacy  12.1.x pages/_middleware: skipped when the ':'-split value
               contains "pages/_middleware" (redirects only, no 401 body)
  patched      15.2.3: header ignored, guard always applies
  any_header   TN: guard lifted by ANY x-middleware-subrequest value (not the
               Next.js behaviour — the random control must stop the finding)
  not_nextjs   TN: vulnerable-like behaviour but no Next.js fingerprint
               (plain server whose /admin reacts to the header)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NEXTJS_MODE", "patched")

NEXT_PAGE = (
    '<!DOCTYPE html><html><head><meta charSet="utf-8"/>'
    '<script src="/_next/static/chunks/main-3f1c.js" defer=""></script></head>'
    '<body><div id="__next">{content}</div>'
    '<script id="__NEXT_DATA__" type="application/json">'
    '{{"props":{{"pageProps":{{}}}},"page":"{page}","query":{{}},"buildId":"Xk2mo1","nextExport":true}}'
    '</script></body></html>'
)
PLAIN_PAGE = "<html><body>{content}</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, page, content):
        if MODE == "not_nextjs":
            self._send(200, PLAIN_PAGE.format(content=content), headers={"Server": "Apache"})
        else:
            self._send(200, NEXT_PAGE.format(content=content, page=page),
                       headers={"X-Powered-By": "Next.js"})

    def _middleware_skipped(self):
        value = self.headers.get("x-middleware-subrequest")
        if value is None:
            return False
        parts = value.split(":")
        if MODE in ("vuln", "not_nextjs"):
            return parts.count("middleware") >= 5
        if MODE == "vuln_src":
            return parts.count("src/middleware") >= 5
        if MODE == "vuln_legacy":
            return "pages/_middleware" in parts
        if MODE == "any_header":
            return True
        return False  # patched

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        guarded = path.startswith("/dashboard") or path.startswith("/admin")
        if guarded and not self._middleware_skipped():
            if path.startswith("/admin") and MODE != "vuln_legacy":
                self._send(401, "Unauthorized", ct="text/plain;charset=UTF-8")
            else:
                self._send(307, "", ct="text/plain;charset=UTF-8", headers={"Location": "/login"})
            return
        if path.startswith("/dashboard"):
            self._page("/dashboard", "<h1>Reports</h1><p>q3 numbers</p>")
        elif path.startswith("/admin"):
            self._page("/admin", "<h1>Settings</h1>")
        elif path.startswith("/login"):
            self._page("/login", "<h1>Please sign in</h1>")
        elif path == "/":
            self._page("/", "<h1>Home</h1>")
        else:
            self._send(404, "This page could not be found.")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
