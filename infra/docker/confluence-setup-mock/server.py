#!/usr/bin/env python3
"""Confluence login-page mock for the CVE-2023-22515 version check.

CONFLUENCE_MODE     vuln → version 8.5.1 | patched (or unset) → version 8.5.2
CONFLUENCE_VERSION  overrides the version the page reports
CONFLUENCE_PAGE     meta   — 8.x login page: ajs-version-number meta + footer span (default)
                    footer — older footer form only ("Atlassian Confluence</a> X.Y.Z")
                    jira   — a Jira login page (ajs-version-number, no Confluence marker)
CONFLUENCE_SSO      1 — /login.action redirects to an external identity provider unless
                    the query carries "nosso" (Data Center SSO 2.0)

Requests to /server-info.action or /setup/* (the exploit path) are answered 404, so a
feed that still relies on them can never pass on this mock.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
from mocklib import serve

VULN_MODE = os.environ.get("CONFLUENCE_MODE", "patched") == "vuln"
VERSION = os.environ.get("CONFLUENCE_VERSION") or ("8.5.1" if VULN_MODE else "8.5.2")
PAGE = os.environ.get("CONFLUENCE_PAGE", "meta")
SSO = os.environ.get("CONFLUENCE_SSO", "") == "1"


def confluence_login_meta(v):
    return f"""<!DOCTYPE html>
<html>
<head>
<title>Log In - Confluence</title>
<meta name="ajs-version-number" content="{v}">
<meta name="ajs-build-number" content="9012">
<meta name="confluence-base-url" content="http://confluence.example">
</head>
<body id="com-atlassian-confluence" class="theme-default login aui-layout aui-theme-default">
<form name="loginform" method="POST" action="/dologin.action"></form>
<div id="footer"><ul id="poweredby"><li class="noprint">Powered by
<a href="https://www.atlassian.com/software/confluence" class="hover-footer-link">Atlassian Confluence</a>
<span id='footer-build-information'>{v}</span></li></ul></div>
</body>
</html>
"""


def confluence_login_footer(v):
    return f"""<html><head><title>Log In - Confluence</title></head>
<body>
<form name="loginform" method="POST" action="/dologin.action"></form>
<div id="footer">Powered by <a href="http://www.atlassian.com/software/confluence">Atlassian Confluence</a> {v}</div>
</body></html>
"""


def jira_login(v):
    return f"""<!DOCTYPE html>
<html><head><title>Log in - Jira</title>
<meta name="application-name" content="JIRA" data-name="jira" data-version="{v}">
<meta name="ajs-version-number" content="{v}">
</head>
<body id="jira" class="aui-layout aui-theme-default page-type-login">
<footer>Atlassian Jira Project Management Software (v{v})</footer>
</body></html>
"""


PAGES = {"meta": confluence_login_meta, "footer": confluence_login_footer, "jira": jira_login}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/login.action")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/login.action" and SSO and "nosso" not in parsed.query.split("&"):
            self.send_response(302)
            self.send_header("Location", "https://idp.example/saml/sso?SAMLRequest=x")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/login.action":
            self._send(200, PAGES.get(PAGE, confluence_login_meta)(VERSION))
        else:
            # /server-info.action, /setup/* and anything else: not served.
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
