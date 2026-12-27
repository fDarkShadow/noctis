#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOGICALDOC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
VERSION = os.environ.get("MOCK_VERSION") or ("9.3.0" if VULN else "9.3.1")
PRODUCT = "OtherDMS" if VARIANT == "other" else "LogicalDOC"



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body="", ct="text/html", headers=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def sharefile(self):
        mode = os.environ.get("MOCK_SHAREFILE", "")
        query = parse_qs(urlsplit(self.path).query)
        host = "%s.%s" % (query.get("subdomain", [""])[0], query.get("apicp", [""])[0])
        if mode == "vuln":
            err = "%s: Name or service not known" % host
        elif mode == "patched":
            err = "Invalid session"
        elif mode == "unlicensed":
            return self._send(500, "com.logicaldoc.gui.common.client.ServerException: Feature not enabled")
        elif mode == "reflect":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        else:
            return self._send(404, "Not found")
        self._send(200, "Sorry, got this error: %s\n\nPlease look at the logs for more details.\n" % err, "text/plain")

    def logout(self):
        # CVE-2024-12245: up to 9.2.2 the session id is concatenated into SQL; on MySQL a backslash ends the string.
        sid = parse_qs(urlsplit(self.path).query).get("sid", [""])[0]
        sleep = re.match(r"x\\' AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)t\)=2-- $", sid)
        if VARIANT == "slow":
            time.sleep(5)
        elif sleep and VULN and VARIANT != "postgresql":
            time.sleep(int(sleep.group(1)))
        self.send_response(204)
        self.end_headers()

    def route(self):
        prefix = "/logicaldoc" if VARIANT == "context" else ""
        if urlsplit(self.path).path == prefix + "/sharefile-callback":
            return self.sharefile()
        if urlsplit(self.path).path == prefix + "/services/rest/system/getInfo" and VARIANT == "rest":
            return self._send(200, '{"productName":"LogicalDOC Community","product":"LogicalDOC","release":"%s"}' % VERSION, "application/json")
        if urlsplit(self.path).path == prefix + "/services/rest/system/getInfo" and VARIANT == "enterprise":
            return self._send(200, '{"productName":"LogicalDOC Enterprise trial","product":"LogicalDOC","release":"%s"}' % VERSION, "application/json")
        if self.path != prefix + "/androidstatus.jsp" or VARIANT == "rest":
            return self._send(404, "Not found")
        self._send(200, '\n\n{"installed":true,"maintenance":false,"version":"%s","versionstring":"%s","productname":"%s","product":"%s"}\n'
                   % (VERSION[:3], VERSION + ".0", PRODUCT, PRODUCT))

    def do_GET(self): self.route()

    def do_DELETE(self):
        prefix = "/logicaldoc" if VARIANT == "context" else ""
        if urlsplit(self.path).path == prefix + "/services/rest/auth/logout":
            return self.logout()
        self._send(404, "Not found")

    def do_POST(self):
        self.data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self.route()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
