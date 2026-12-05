#!/usr/bin/env python3
"""Apache Jetspeed 2 portal mock — CVE-2016-0712 / CVE-2016-2171.

JETSPEED_MODE:
  vuln     Jetspeed 2.3.0: the page path after /portal is copied unescaped
           into the portlet action links (CVE-2016-0712), and the User
           Manager REST service lists users without authentication
           (CVE-2016-2171).
  vuln22   Jetspeed 2.2.x: same path reflection, but no User Manager REST
           service (404) — the REST services arrived in 2.3.0.
  patched  Jetspeed 2.3.1: AbstractPortalURL.setPath() strips ' and " from
           the path (path.replaceAll("['\"]", "")), and the REST services
           answer 401 "Insufficient privilege" without an admin session.
  reflector  not Jetspeed: any path answers 200 and is echoed unescaped into
           a link (generic URL reflection) — must not be reported as
           CVE-2016-0712.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("JETSPEED_MODE", "patched")
CTX = "/jetspeed"

PAGE = """<!DOCTYPE html>
<html><head><title>Welcome to Jetspeed 2</title>
<link rel="stylesheet" href="{ctx}/decorations/layout/jetspeed/css/styles.css"/></head>
<body class="layout-Jetspeed">
<div class="portlet jetspeed">
 <div class="PTitle"><div class="PTitleContent">Login</div>
  <div class="PActionBar">
   <a href="http://{host}{ctx}/portal/{path}/__pm0x3j2-admin0x3login0x2LoginPortlet0x2loginportlet__0x5minimized" title="Minimize" class="action portlet-action"><img src="{ctx}/decorations/portlet/images/minimized.gif" alt="Minimize" border="0"/></a>
   <a href="http://{host}{ctx}/portal/{path}/__pm0x3j2-admin0x3login0x2LoginPortlet0x2loginportlet__0x5maximized" title="Maximize" class="action portlet-action"><img src="{ctx}/decorations/portlet/images/maximized.gif" alt="Maximize" border="0"/></a>
  </div></div>
 <form method="POST" action="{ctx}/login/proxy">
  <table><tr><td>Username</td><td><input type="text" name="org.apache.jetspeed.login.username"/></td></tr>
  <tr><td>Password</td><td><input type="password" name="org.apache.jetspeed.login.password"/></td></tr></table>
  <input type="submit" value="Login"/>
 </form>
</div>
<p>Powered by Jetspeed 2</p>
</body></html>
"""

USERS = {
    "recordsReturned": 1,
    "totalRecords": 5,
    "startIndex": 0,
    "sort": "userName",
    "dir": "asc",
    "pageSize": 1,
    "records": [{"userName": "admin", "firstName": "", "lastName": "", "roles": "admin,user"}],
    "availableRules": ["default", "j2", "role-fallback"],
    "templates": ["/_user/template/"],
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw_path = urlsplit(self.path).path
        path = unquote(raw_path)  # the servlet container decodes PATH_INFO

        if MODE == "reflector":
            self._send(200, '<html><body><a href="%s">reload</a></body></html>' % path)
            return

        if path.startswith(CTX + "/services/usermanager/users"):
            if MODE == "vuln":
                self._send(200, json.dumps(USERS), "application/json")
            elif MODE == "patched":
                self._send(401, json.dumps({"status": 401, "message": "Insufficient privilege to access this REST service"}),
                           "application/json")
            else:
                self._send(404, "Not Found", "text/plain")
            return

        if path == CTX + "/portal" or path.startswith(CTX + "/portal/"):
            page_path = path[len(CTX + "/portal"):].lstrip("/")
            if MODE == "patched":
                page_path = page_path.replace('"', "").replace("'", "")
            host = self.headers.get("Host", "localhost")
            self._send(200, PAGE.format(ctx=CTX, host=host, path=page_path))
            return

        if path in ("/", CTX, CTX + "/"):
            self.send_response(302)
            self.send_header("Location", CTX + "/portal/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
