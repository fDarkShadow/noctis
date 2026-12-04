#!/usr/bin/env python3
"""SmarterTools SmarterStats login page mock.

SMARTERSTATS_MODE=vuln    -> footer "SmarterStats Enterprise 6.2.4100"
SMARTERSTATS_MODE=patched -> footer "SmarterStats Enterprise 6.2.4210"
SMARTERSTATS_FOOTER=<text> overrides the footer link text (TP/TN variants).
SMARTERSTATS_VDIR=1       -> serve the login page under /SmarterStats/ only.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SMARTERSTATS_MODE", "patched") == "vuln"
FOOTER = os.environ.get(
    "SMARTERSTATS_FOOTER",
    "SmarterStats Enterprise 6.2.4100" if VULN_MODE else "SmarterStats Enterprise 6.2.4210",
)
VDIR = os.environ.get("SMARTERSTATS_VDIR", "") == "1"
LOGIN_PATH = "/SmarterStats/login.aspx" if VDIR else "/login.aspx"

LOGIN_PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head><title>Login - SmarterStats</title></head>
<body>
<form name="aspnetForm" method="post" action="login.aspx" id="aspnetForm">
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwUKMTY1NDU2MTA1MmRk" />
<div class="LoginTitle">Login to SmarterStats</div>
<table>
<tr><td>Username:</td><td><input name="ctl00$MPH$txtUserName" type="text" id="ctl00_MPH_txtUserName" /></td></tr>
<tr><td>Password:</td><td><input name="ctl00$MPH$txtPassword" type="password" id="ctl00_MPH_txtPassword" /></td></tr>
</table>
<input type="submit" name="ctl00$MPH$btnLogin" value="Login" id="ctl00_MPH_btnLogin" />
</form>
<div class="Footer"><a href='http://www.smartertools.com/smarterstats/web-analytics-seo-software.aspx' target='_blank'>{footer}</a>&nbsp;|&nbsp;<a href='http://www.smartertools.com/smarterstats/web-analytics-seo-software.aspx' target='_blank'>Web Log Analytics &amp; SEO Software</a></div>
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
        path = self.path.split("?", 1)[0]
        if path.lower() == LOGIN_PATH.lower():
            self._send(200, LOGIN_PAGE.replace("{footer}", FOOTER))
        elif path == "/" or path.lower() == "/default.aspx":
            self._send(302, "", extra={"Location": LOGIN_PATH})
        else:
            self._send(404, "<html><body><h2>404 - File or directory not found.</h2></body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
