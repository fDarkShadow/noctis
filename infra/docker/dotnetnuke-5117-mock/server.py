#!/usr/bin/env python3
"""Mock for the DotNetNuke DNNArticle module — DNNArticleRSS.aspx categoryid SQL
injection (CVE-2013-5117), on SQL Server.

DNNARTICLE_MODE:
  vuln     DesktopModules/DNNArticle/DNNArticleRSS.aspx?moduleid=0&categoryid=<expr>
           pastes categoryid unquoted into a query; an expression that
           converts text to int fails with the SQL Server conversion error that
           quotes the text (ASP.NET yellow error page). Emulated: `1 or 1=@@version`
           and `1 or 1=convert(int,'NOCTIS'+cast(A*B as varchar(20)))`.
  patched  categoryid cast to an integer, the RSS feed is served.
  echo     the page reflects the raw query string and never runs SQL.
DNNARTICLE_DIR (e.g. /dnn) serves the module under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DNNARTICLE_MODE", "patched")
BASE = os.environ.get("DNNARTICLE_DIR", "").rstrip("/")
ENDPOINT = (BASE + "/desktopmodules/dnnarticle/dnnarticlerss.aspx").lower()
VERSION = ("Microsoft SQL Server 2008 R2 (SP2) - 10.50.4000.0 (X64) \n"
           "\tJun 28 2012 08:36:30 \n\tExpress Edition (64-bit) on Windows NT 6.1")
CONV = re.compile(
    r"^\s*1\s+or\s+1\s*=\s*convert\(\s*int\s*,\s*'NOCTIS'\s*\+\s*cast\(\s*(\d+)\s*\*\s*(\d+)"
    r"\s+as\s+varchar\(\d+\)\s*\)\s*\)\s*$", re.I)


def error_page(typ, text):
    return ("<html><head><title>Conversion failed</title></head><body>"
            "<h2>Server Error in '/' Application.</h2><pre>"
            "System.Data.SqlClient.SqlException: Conversion failed when converting the "
            "%s value '%s' to data type int.</pre></body></html>" % (typ, text))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path.lower() != ENDPOINT or MODE not in ("vuln", "patched", "echo"):
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        cat = q.get("categoryid", ["0"])[0]
        if MODE == "echo":
            return self._send(200, "<html><body>Bad request: " + u.query + "</body></html>")
        if MODE == "vuln":
            if re.match(r"^\s*1\s+or\s+1\s*=\s*@@version\s*$", cat, re.I):
                return self._send(500, error_page("nvarchar", VERSION))
            m = CONV.match(cat)
            if m:
                return self._send(500, error_page("varchar", "NOCTIS%d" % (int(m[1]) * int(m[2]))))
            if not re.fullmatch(r"\d+", cat.strip()):
                return self._send(500, "<html><body>Incorrect syntax near the keyword 'or'.</body></html>")
        return self._send(200, '<?xml version="1.0"?><rss version="2.0"><channel>'
                               '<title>Articles</title></channel></rss>', "application/xml")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
