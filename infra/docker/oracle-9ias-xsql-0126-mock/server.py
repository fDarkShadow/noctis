#!/usr/bin/env python3
"""Oracle XSQL Servlet demo pages mock — client stylesheet override (CVE-2001-0126).

Serves <XSQL_PREFIX>/airport/airport.xsql and <XSQL_PREFIX>/helloworld/helloworld.xsql
(XSQL_PREFIX defaults to /xsql/demo; /xsql/java/demo is the Oracle 8.1.7 layout).

XSQL_MODE:
  vuln     the servlet honours the xml-stylesheet parameter: "none" returns the
           raw XML datagram, an http(s) URL is fetched as the stylesheet
           (a real outbound request) and an XSLT error page is returned
  patched  allow-client-style="no": xml-stylesheet is ignored, the page is
           always rendered through its own stylesheet (HTML)
  echo     honeypot-like: every .xsql URL returns the same raw-looking XML
           (echoing the query), whatever the parameter; fetches nothing
  fetchall catch-all honeypot: 200 on every path, and fetches any http(s)
           URL found in the query string (no finding expected)
"""
import html
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XSQL_MODE", "patched")
PREFIX = os.environ.get("XSQL_PREFIX", "/xsql/demo").rstrip("/")
SERVER = "Oracle9iAS/9.0.2 Oracle HTTP Server"

PAGES = {
    PREFIX + "/airport/airport.xsql": (
        "<?xml version = '1.0'?>\n<ROWSET/>",
        "<html><head><title>Airport Code Lookup</title></head><body>"
        "<h2>Airport Code Lookup</h2><form><input name=\"airport\"/></form></body></html>",
    ),
    PREFIX + "/helloworld/helloworld.xsql": (
        "<?xml version = '1.0'?>\n<ROWSET><ROW num=\"1\"><GREETING>Hello World</GREETING></ROW></ROWSET>",
        "<html><body><h1>Hello World</h1></body></html>",
    ),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", SERVER)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        style = parse_qs(url.query).get("xml-stylesheet", [None])[0]
        if MODE == "fetchall":
            for vals in parse_qs(url.query).values():
                for v in vals:
                    if v.startswith(("http://", "https://")):
                        try:
                            urllib.request.urlopen(v, timeout=5).read()
                        except Exception:
                            pass
            self._send(200, "<html><body>Welcome</body></html>")
            return
        if MODE == "echo" and url.path.endswith(".xsql"):
            self._send(200, "<?xml version = '1.0'?>\n<ROWSET><ROW num=\"1\"><Q>"
                            + html.escape(url.query) + "</Q></ROW></ROWSET>", "text/xml")
            return
        page = PAGES.get(url.path)
        if page is None:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        raw, styled = page
        if MODE == "vuln" and style is not None:
            if style == "none":
                self._send(200, raw, "text/xml")
                return
            if style.startswith(("http://", "https://")):
                try:
                    urllib.request.urlopen(style, timeout=5).read()
                except Exception:
                    pass
                self._send(200, "<?xml version = '1.0'?>\n<xsql-error action=\"xml-stylesheet\">"
                                "<message>XSQL-011: Error processing XSLT stylesheet</message>"
                                "</xsql-error>", "text/xml")
                return
        self._send(200, styled)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
