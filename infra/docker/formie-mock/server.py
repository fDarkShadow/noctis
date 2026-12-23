#!/usr/bin/env python3
# CVE-2026-52889. Contact page with a Formie form whose Hidden fields default to the User-Agent and Referer.
# vuln evaluates `{% header 'N: ' ~ (a*b) %}` found in those headers like Craft does; patched echoes it as text.
# FORMIE_VARIANT=noform serves no Formie form; reflect copies the request headers back without computing.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

TAG = re.compile(r"\{% header '([A-Za-z-]+): ' ~ \((\d+)\*(\d+)\) %\}")
VULN = os.environ.get("FORMIE_MODE", "patched") == "vuln"
VARIANT = os.environ.get("FORMIE_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self._send(200, '<html><body><a href="/contact">Contact</a></body></html>')
        elif path == "/contact":
            self._contact()
        else:
            self._send(404, "Not found")

    def _contact(self):
        ua = self.headers.get("User-Agent", "")
        ref = self.headers.get("Referer", "")
        extra = [("X-Powered-By", "Craft CMS")]
        if VULN and VARIANT != "noform":
            for value in (ua, ref):
                m = TAG.search(value)
                if m:
                    extra.append((m.group(1), str(int(m.group(2)) * int(m.group(3)))))
        if VARIANT == "reflect":
            extra.append(("X-Noctis-Probe", ua))
        if VARIANT == "noform":
            self._send(200, "<html><body><form></form></body></html>", extra=extra)
            return
        self._send(200, '<html><body><form class="fui-form" data-fui-form="{}">'
                   '<input type="hidden" name="fields[ua]" value="%s"></form></body></html>' % html.escape(ua),
                   extra=extra)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
