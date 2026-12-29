#!/usr/bin/env python3
# Mimics Liferay's GoogleGadgetServlet. Modes: vuln (7.4.3.112: address copied as sent), patched (7.4.3.132:
# address HTML-escaped), echo (another server that repeats every address in an HTML page).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("LIFERAY_GADGET_MODE", "patched")


def escape(s):
    for a, b in (("&", "&amp;"), ("<", "&lt;"), (">", "&gt;"), ('"', "&#34;"), ("'", "&#39;")):
        s = s.replace(a, b)
    return s


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = "http://" + self.headers.get("Host", "localhost") + self.path
        if MODE == "echo":
            self._send(200, '<html><iframe src="%s"></iframe></html>' % url.replace("/google_gadget", "/widget"), "text/html")
            return
        if not self.path.startswith("/google_gadget/") or "/-/" not in self.path:
            self._send(404, "Not found", "text/plain")
            return
        # an unknown portlet id is used as the title
        title = unquote(self.path.split("/-/", 1)[1])
        src = url.replace("/google_gadget", "/widget", 1)
        if MODE != "vuln":
            src = escape(src)
        self._send(200, '<?xml version="1.0" encoding="UTF-8"?><Module><ModulePrefs title="%s"/><Content type="html">'
                        '<![CDATA[<iframe frameborder="0" height="100%%" src="%s" width="100%%"></iframe>]]></Content>'
                        '</Module>' % (title, src), "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
