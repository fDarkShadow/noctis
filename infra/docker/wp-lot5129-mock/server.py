#!/usr/bin/env python3
"""WordPress plugin mock of lot 5129 (CVE-2024-56030 and CVE-2024-56034).

W_PLUGIN   10centmail (public unsubscribe page) or suc (Services updates for customers form)
W_MODE     vuln (value printed as sent) or patched (value HTML-escaped)
W_PREFIX   directory WordPress lives under (default "")
W_VARIANT  "" default; "nowidget" (suc) the form is on no page, only the readme is served;
           "echo" a catch-all echoing every request;
           "copy" (suc) another plugin printing the same form, without this plugin's stylesheet
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PLUGIN = os.environ.get("W_PLUGIN", "10centmail")
VULN = os.environ.get("W_MODE", "patched") == "vuln"
PREFIX = os.environ.get("W_PREFIX", "")
VARIANT = os.environ.get("W_VARIANT", "")
SUC_README = "/wp-content/plugins/service-updates-for-customers/readme.txt"


def show(value):
    return value if VULN else html.escape(value, quote=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "echo":
            return self._send(200, "You asked for " + unquote(self.path))
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if PLUGIN == "10centmail":
            query = parse_qs(url.query, keep_blank_values=True)
            if path == "/" and query.get("10cent") == ["unsubscribe_form"] and not query.get("list", [""])[0]:
                email = show(query.get("email", [""])[0])
                return self._send(500, '<div class="wp-die-message"><p>Something went wrong when trying to '
                                       "unsubscribe your email address at: %s</p></div>" % email)
            return self._send(200, "<html><body>Blog</body></html>")
        if path == SUC_README and VARIANT != "copy":
            version = "1.0" if VULN else "1.1"
            return self._send(200, "=== Services updates for customers ===\nStable tag: %s\n" % version,
                              "text/plain")
        if (path == "/index.php" or path.startswith("/index.php/")) and VARIANT != "nowidget":
            action = show("http://mock" + PREFIX + unquote(path) + "?" + url.query)
            style = ("" if VARIANT == "copy" else "<link rel='stylesheet' href='http://mock%s/wp-content/plugins/"
                     "service-updates-for-customers/suc-css/suc_style.css'>" % PREFIX)
            return self._send(200, style + "<form name='quick_subscribe_form' id='quick_subscribe_form' method='POST' "
                                   "action='%s' ><input type='text' name='QS_user_email_widget'></form>" % action)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
