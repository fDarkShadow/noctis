#!/usr/bin/env python3
"""OFBiz view and footer mock. OFBIZ_MODE: vuln | patched | other (not OFBiz) |
open (serves the portal marker on every path, as a catch-all would)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OFBIZ_MODE", "patched")
PORTAL = '<html><title>OFBiz: Catalog Manager: </title><div id="portalContainerId"></div></html>'
SESSIONS = {}


def footer(release):
    return ('<html><title>OFBiz: Catalog Manager: Login</title><span>Copyright The Apache Software Foundation. '
            'Powered by\n        <a href="http://ofbiz.apache.org" target="_blank">Apache OFBiz.</a> Release\n'
            '%s. revision: 0</span></html>' % release)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=None):
        body = body.encode()
        self.send_response(code)
        if cookie:
            self.send_header("Set-Cookie", "JSESSIONID=%s; Path=/catalog; HttpOnly" % cookie)
            self.send_header("Set-Cookie", "OFBiz.Visitor=10012; Path=/")
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "open":
            return self._send(200, PORTAL, "AB12.jvm1")
        parts = url.path.strip("/").split("/")
        if MODE == "other" or len(parts) < 3 or parts[0] != "catalog" or parts[1] != "control":
            return self._send(404, "<html>Not found</html>")
        login = footer("24.09.07" if MODE == "vuln" else "24.09.08")
        request = parts[2]
        if request == "main":
            return self._send(401, login)
        if request == "ListLocales":
            if len(parts) > 3:
                return self._send(200, PORTAL) if MODE == "vuln" else self._send(401, login)
            sid = "%s.jvm1" % os.urandom(8).hex().upper()
            SESSIONS[sid] = parse_qs(url.query).get("_LAST_VIEW_NAME_", [""])[0]
            return self._send(200, "<html>ListLocales</html>", sid)
        if request == "setSessionLocale":
            sid = self.headers.get("Cookie", "").partition("JSESSIONID=")[2]
            if MODE == "vuln" and SESSIONS.get(sid) == "showPortalPage":
                return self._send(200, PORTAL)
            return self._send(401, login)
        self._send(404, "<html>Not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
