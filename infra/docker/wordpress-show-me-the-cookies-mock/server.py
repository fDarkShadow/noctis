#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# vuln: release 1.0 (cookie values go through do_shortcode); patched: 1.1 (values escaped, no shortcodes).
VULN = os.environ.get("SMTC_MODE", "patched") == "vuln"
NOPAGE = os.environ.get("SMTC_NOPAGE") == "1"  # plugin active, no page carries the shortcode
OTHER = os.environ.get("SMTC_OTHER") == "1"
CATCHALL = os.environ.get("SMTC_CATCHALL") == "1"  # echoes cookies back on every path


def cookie_list(header):
    items = []
    for part in (header or "").split(";"):
        name, sep, value = part.strip().partition("=")
        if not sep:
            continue
        value = unquote(value)
        m = re.match(r"\[audio mp3=([^\]\s]+)\]$", value)
        if VULN and m:
            value = '<audio class="wp-audio-shortcode" controls="controls"><source type="audio/mpeg" src="%s" /></audio>' % m[1]
        items.append("<li><b> %s</b> : %s</li>" % (name, value))
    return "<ol>%s</ol>" % "".join(items)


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

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}

    def do_GET(self):
        url = urlsplit(self.path)
        if CATCHALL:
            return self._send(200, "<pre>%s</pre>" % unquote(self.headers.get("Cookie") or ""))
        if not OTHER and url.path == "/wp-content/plugins/show-me-the-cookies/readme.txt":
            ver = "1.0" if VULN else "1.1"
            return self._send(200, "=== Show Me The Cookies ===\nStable tag: %s\n" % ver, "text/plain")
        if not OTHER and not NOPAGE and url.path == "/cookie-policy/":
            return self._send(200, "<html><body>%s</body></html>" % cookie_list(self.headers.get("Cookie")))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
