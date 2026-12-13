#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SIMPNEWS_MODE", "patched") == "vuln"
# SIMPNEWS_ECHO=1: request-echo honeypot (every request answered 200 with the request echoed back)
ECHO = os.environ.get("SIMPNEWS_ECHO") == "1"
SCRIPT = "/var/www/html/simpnews/news.php"


def echo_page(h):
    """Request-echo honeypot: HTTP 200 with the raw request line and headers."""
    txt = h.requestline + "\n" + "".join("%s: %s\n" % kv for kv in h.headers.items())
    return "<html><body><pre>" + txt + "</pre>\n" + unquote(txt) + "</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if ECHO:
            return self._send(200, echo_page(self))
        u = urlsplit(self.path)
        if u.path == "/simpnews/news.php":
            q = parse_qs(u.query)
            out = ""
            for p in ("layout", "sortorder"):
                if p in q:
                    v = q[p][0]
                    out += "<p>%s: %s</p>" % (p, v if VULN_MODE else escape(v))
            lang = q.get("lang", [""])[0]
            if lang and VULN_MODE:
                out += ("<br />\n<b>Warning</b>:  include(language/%s/lang.php) "
                        "[<a href='function.include'>function.include</a>]: failed to open "
                        "stream: No such file or directory in <b>%s</b> on line <b>31</b><br />\n"
                        % (lang, SCRIPT))
            self._send(200, "<html><head><title>SimpNews</title></head><body>"
                            "<h1>SimpNews 2.47.03</h1>%s</body></html>" % out)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
