#!/usr/bin/env python3
"""Mock for CVE-2013-5122 (Cisco Linksys EA2700/EA3500/E4200/EA4500 port 8083
authentication bypass).

Affected firmwares expose a second web server on TCP 8083 that serves the same
admin interface as port 80 but never asks for HTTP authentication. The test
infrastructure publishes this mock on a dynamic port, which plays the role of
that bypass listener.

vuln mode   : /Management.asp (the admin "Management" page, which holds the
              router-password form `http_passwd` / `http_passwdConfirm`) is
              served with 200 and no credentials, as the 8083 listener does.
patched mode: every admin page requires HTTP Basic auth and answers 401, as
              port 80 does (and as 8083 does once fixed / no longer listening).

The page carries a dummy value in the password field, like the real firmware,
so a feed that echoed the page into its evidence would show it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("LINKSYS_MODE", "patched") == "vuln"

MANAGEMENT_PAGE = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<HTML><HEAD>
<META http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
<TITLE>Management</TITLE>
<LINK REL="stylesheet" TYPE="text/css" HREF="style.css">
</HEAD>
<BODY onload="init()">
<FORM name="password" method="post" action="apply.cgi">
<INPUT type="hidden" name="submit_button" value="Management">
<INPUT type="hidden" name="change_action">
<INPUT type="hidden" name="action" value="Apply">
<TABLE>
<TR><TD class="bwhead">Router Password:</TD>
<TD><INPUT type="password" maxLength="32" size="20" value="d6nw5v1x2pc7st9m" name="http_passwd"></TD></TR>
<TR><TD class="bwhead">Re-enter to confirm:</TD>
<TD><INPUT type="password" maxLength="32" size="20" value="d6nw5v1x2pc7st9m" name="http_passwdConfirm"></TD></TR>
<TR><TD class="bwhead">Web Access:</TD>
<TD><INPUT type="checkbox" name="_http_enable" value="1" checked>HTTP
<INPUT type="checkbox" name="_https_enable" value="1">HTTPS</TD></TR>
<TR><TD class="bwhead">Remote Management:</TD>
<TD><INPUT type="radio" name="remote_management" value="1">Enabled
<INPUT type="radio" name="remote_management" value="0" checked>Disabled</TD></TR>
</TABLE>
</FORM>
<P>Cisco Systems, Inc. Linksys E4200</P>
</BODY></HTML>
"""

UNAUTHORIZED = (
    "<HTML><HEAD><TITLE>401 Unauthorized</TITLE></HEAD>\n"
    "<BODY><H4>401 Unauthorized</H4>Authorization required.</BODY></HTML>\n"
)

ADMIN_PAGES = ("/", "/index.asp", "/Management.asp", "/Status_Router.asp")


class Handler(BaseHTTPRequestHandler):
    server_version = "httpd"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path not in ADMIN_PAGES:
            self._send(404, "<HTML><BODY>404 Not Found</BODY></HTML>\n")
        elif not VULN_MODE:
            self._send(401, UNAUTHORIZED,
                       extra={"WWW-Authenticate": 'Basic realm="Linksys E4200"'})
        elif path == "/Management.asp":
            self._send(200, MANAGEMENT_PAGE)
        else:
            self._send(200, "<HTML><HEAD><TITLE>Setup</TITLE></HEAD>"
                            "<BODY>Linksys E4200</BODY></HTML>\n")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
