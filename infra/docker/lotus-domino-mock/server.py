#!/usr/bin/env python3
"""Lotus / HCL Domino HTTP mock — default databases readable anonymously.

DOMINO_MODE:
  vuln      names.nsf, catalog.nsf and help/help6_admin.nsf render as Domino views for
            anonymous users; homepage.nsf is the "Domino Administrator ... Help" landing
            page (Domino markup, but excluded);
            other default databases answer 401; unknown paths the Domino 404 page.
  zmerge    only the ZMerge zmevladm.nsf renders anonymously (CVE-2002-0664).
  nohdr     like vuln, but no Server header: Domino is recognised from its 404 page.
  patched   default databases ask for credentials: names.nsf redirects to the session
            login form (?Login, 200 + password field), others answer 401.
  catchall  every path, absent databases included, renders the same Domino view.
  other     not Domino (nginx): /names.nsf renders Domino-like markup, nothing else.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DOMINO_MODE", "patched")

DEFAULT_DBS = {"/names.nsf", "/catalog.nsf", "/log.nsf", "/domlog.nsf", "/webadmin.nsf",
               "/setup.nsf", "/zmevladm.nsf", "/homepage.nsf", "/admin4.nsf",
               "/statrep.nsf", "/events4.nsf", "/cersvr.nsf", "/mail.box"}


def view_page(db, title):
    return f"""<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html>
<head>
<title>{title}</title><script language="JavaScript" type="text/javascript">
<!--
document._domino_target = "_self";
function _doClick(v, o, t, h) {{
  var form = document._DominoForm;
  if (form.onsubmit) {{
     var retVal = form.onsubmit();
     if (typeof retVal == "boolean" && retVal == false)
       return false;
  }}
  var target = document._domino_target;
  if (o.href != null) {{
    if (o.target != null)
       target = o.target;
  }} else {{
    if (t != null)
      target = t;
  }}
  form.target = target;
  form.__Click.value = v;
  if (h != null)
    form.action += h;
  form.submit();
  return false;
}}
// -->
</script>
</head>
<body text="#000000" bgcolor="#FFFFFF">

<form method="post" action="{db}/People?OpenView&amp;Seq=1" name="_DominoForm">
<input type="hidden" name="__Click" value="0"><table border="0" cellpadding="2" cellspacing="0">
<tr valign="top"><td><a href="{db}/People?OpenView&amp;Start=1&amp;Count=30&amp;Expand=1"><img src="/icons/expand.gif" border="0" alt="Show details for A"></a></td>
<td><a href="{db}/85255e01001356a8852554c200753106/3b1c0a2f5e6d7c8b85257a070074d731?OpenDocument">Administrator</a></td></tr>
<tr valign="top"><td><img src="/icons/ecblank.gif" border="0" height="1" width="16" alt=""></td>
<td><a href="{db}/85255e01001356a8852554c200753106/9f00aa11bb22cc33852566ac0037f284?OpenDocument">LocalDomainServers</a></td></tr>
<tr valign="top"><td></td><td><a href="{db}/85255e01001356a8852554c200753106/77aa11bb22cc33dd852566ac0037f284?OpenDocument">Domino Administrators</a></td></tr>
</table>
<a href="{db}/People?OpenView&amp;Start=30&amp;Count=30">Next</a> | <a href="/help/help9_client.nsf?OpenDatabase">Help</a>
</form>
</body>
</html>
"""


LANDING = """<html><head><title>Domino Administrator</title></head>
<body><h1>Welcome to the Domino server</h1>
<p><a href="/homepage.nsf/Welcome?OpenPage"><img src="/icons/ecblank.gif" alt=""></a></p>
<p><a href="/help/help9_admin.nsf">Domino Administrator 9 Help</a></p></body></html>
"""

LOGIN = """<html>
<head>
<title>Server Login</title>
</head>
<body text="#000000" bgcolor="#FFFFFF">
<form method="post" action="/names.nsf?Login" name="_DominoForm">
<table><tr><td>User name:</td><td><input name="Username" value="" size="20" maxlength="256"></td></tr>
<tr><td>Password:</td><td><input name="Password" value="" type="password" size="20" maxlength="256"></td></tr></table>
<input type="hidden" name="RedirectTo" value="/names.nsf">
<input type="submit" value="Log In">
</form>
</body>
</html>
"""

NOT_FOUND = """<html>
<head>
<title>Error</title></head>
<body text="#000000">
<h1>Error 404</h1>HTTP Web Server: Lotus Notes Exception - File does not exist<p>
</body>
</html>
"""

UNAUTH = """<html><head><title>Error</title></head><body text="#000000">
<h1>Error 401</h1>HTTP Web Server: You are not authorized to access this resource</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_response(self, code, message=None):
        # No BaseHTTP "Server:" header: each mode sets its own (or none).
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())

    def _send(self, code, body, ct="text/html; charset=US-ASCII", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        if MODE == "other":
            self.send_header("Server", "nginx/1.24.0")
        elif MODE != "nohdr":
            self.send_header("Server", "Lotus-Domino")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        low = path.lower()

        if MODE == "catchall":
            return self._send(200, view_page(path, "Directory"))

        if MODE == "other":
            if low == "/names.nsf":
                return self._send(200, view_page(path, "Directory"))
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

        if path == "/":
            return self._send(200, LANDING)

        if MODE == "patched":
            if low == "/names.nsf" and query.lower() == "login":
                return self._send(200, LOGIN)
            if low == "/names.nsf":
                return self._send(302, "", extra={"Location": "/names.nsf?Login"})
            if low in DEFAULT_DBS:
                return self._send(401, UNAUTH, extra={"WWW-Authenticate": 'Basic realm="/"'})
            return self._send(404, NOT_FOUND)

        readable = ({"/zmevladm.nsf"} if MODE == "zmerge"
                    else {"/names.nsf", "/catalog.nsf", "/help/help6_admin.nsf"})
        if low in readable:
            title = {"/names.nsf": "Directory", "/catalog.nsf": "Catalog",
                     "/help/help6_admin.nsf": "Domino 6 Administration Help",
                     "/zmevladm.nsf": "ZMerge Administration"}[low]
            return self._send(200, view_page(path, title))
        if low == "/homepage.nsf":
            return self._send(200, LANDING)
        if low in DEFAULT_DBS:
            return self._send(401, UNAUTH, extra={"WWW-Authenticate": 'Basic realm="/"'})
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
