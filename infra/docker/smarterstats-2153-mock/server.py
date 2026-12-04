#!/usr/bin/env python3
"""SmarterTools SmarterStats / SmarterMail login page mock (CVE-2011-2153).

The login page is an ASP.NET WebForms page: its <form action> repeats the
request's query string (HTML-encoded, "&" -> "&amp;"), which is how the
autologin shortcut's txtUser / txtPass values end up in the page.

SMARTERSTATS_MODE=vuln    -> footer "SmarterStats Enterprise 6.0.3920"
SMARTERSTATS_MODE=patched -> footer "SmarterStats Enterprise 7.0.4155"
SMARTERSTATS_FOOTER=<text> overrides the footer link text ("" = no version).
SMARTERSTATS_BRAND=SmarterMail serves a SmarterMail login page instead (TN).
SMARTERSTATS_REFLECT=0    -> form action without the query string.
SMARTERSTATS_VDIR=1       -> serve the login page under /SmarterStats/ only.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SMARTERSTATS_MODE", "patched") == "vuln"
BRAND = os.environ.get("SMARTERSTATS_BRAND", "SmarterStats")
FOOTER = os.environ.get(
    "SMARTERSTATS_FOOTER",
    BRAND + (" Enterprise 6.0.3920" if VULN_MODE else " Enterprise 7.0.4155"),
)
REFLECT = os.environ.get("SMARTERSTATS_REFLECT", "1") != "0"
VDIR = os.environ.get("SMARTERSTATS_VDIR", "") == "1"
LOGIN_PATH = "/SmarterStats/login.aspx" if VDIR else "/login.aspx"

LOGIN_PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head><title>Login - {brand}</title></head>
<body>
<form name="aspnetForm" method="post" action="{action}" id="aspnetForm">
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwUKMTY1NDU2MTA1MmRk" />
<div class="LoginTitle">Login to {brand}</div>
<table>
<tr><td>Site ID:</td><td><input name="ctl00$MPH$txtSiteID" type="text" id="ctl00_MPH_txtSiteID" /></td></tr>
<tr><td>Username:</td><td><input name="ctl00$MPH$txtUserName" type="text" id="ctl00_MPH_txtUserName" /></td></tr>
<tr><td>Password:</td><td><input name="ctl00$MPH$txtPassword" type="password" id="ctl00_MPH_txtPassword" /></td></tr>
</table>
<input type="submit" name="ctl00$MPH$btnLogin" value="Login" id="ctl00_MPH_btnLogin" />
</form>
<div class="Footer">{footer}</div>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Microsoft-IIS/7.5")
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path.lower() == LOGIN_PATH.lower():
            action = "login.aspx"
            if REFLECT and query:
                action += "?" + html.escape(query, quote=True)
            footer = (
                "<a href='http://www.smartertools.com/' target='_blank'>%s</a>" % FOOTER
                if FOOTER else "SmarterTools Inc."
            )
            page = LOGIN_PAGE.replace("{brand}", BRAND).replace("{action}", action).replace("{footer}", footer)
            self._send(200, page)
        elif path == "/" or path.lower() == "/default.aspx":
            self._send(302, "", extra={"Location": LOGIN_PATH})
        else:
            self._send(404, "<html><body><h2>404 - File or directory not found.</h2></body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
