#!/usr/bin/env python3
"""Zimbra ProxyServlet SSRF mock (CVE-2019-9621).

Answers like zm-mailbox:
- POST /service/soap AuthRequest (urn:zimbraAccount) with the right
  account/password -> AuthResponse carrying an authToken (mail-side, non-admin).
- /service/proxy?target=<url> (ProxyServlet.doProxy):
  * isAdminRequest() is req.getServerPort() == 7071, i.e. the port of the Host
    header; admin mode reads the ZM_ADMIN_AUTH_TOKEN cookie, user mode
    ZM_AUTH_TOKEN. No/unknown token -> 401.
  * vuln: an admin-mode request skips checkPermissionOnTarget() whatever the
    token (no isAdmin() check) and proxies the target.
  * patched (8.8.11p3+): `isAdmin && !authToken.isAdmin()` -> 401
    "permission denied".
  * user mode: checkPermissionOnTarget() refuses loopback/private hosts -> 403.
  Proxying https://127.0.0.1:7071/service/admin/soap without an admin token
  returns the admin SoapServlet's AUTH_REQUIRED fault (HTTP 500), as the real
  admin service does for an unauthenticated NoOpRequest.
"""
import os, re
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ZIMBRA_9621_MODE", "patched") == "vuln"
USER = os.environ.get("ZIMBRA_USER", "noctis@zimbra.test")
PASSWORD = os.environ.get("ZIMBRA_PASSWORD", "NoctisZimbra2019!")
TOKEN = "0_4f1c2a9e5b7d8c3e6f0a1b2c3d4e5f60718293a4_69643d33363a"

ADMIN_FAULT = (
    '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body>'
    '<soap:Fault><soap:Code><soap:Value>soap:Sender</soap:Value></soap:Code>'
    '<soap:Reason><soap:Text>no valid authtoken present</soap:Text></soap:Reason>'
    '<soap:Detail><Error xmlns="urn:zimbra"><Code>service.AUTH_REQUIRED</Code>'
    '<Trace>qtp1-12:1575000000000:abcdef</Trace></Error></soap:Detail>'
    '</soap:Fault></soap:Body></soap:Envelope>'
)


def jetty_error(code, msg):
    return (f"<html><head><title>Error {code} {msg}</title></head><body>"
            f"<h2>HTTP ERROR {code}</h2><p>Problem accessing /service/proxy. "
            f"Reason:<pre>    {msg}</pre></p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html;charset=utf-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n > 0 else ""

    def _cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def _soap(self, body):
        if "AuthRequest" in body:
            acct = re.search(r"<account[^>]*>([^<]*)</account>", body)
            pw = re.search(r"<password>([^<]*)</password>", body)
            if acct and pw and acct.group(1) == USER and pw.group(1) == PASSWORD:
                self._send(200,
                    '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope">'
                    '<soap:Header><context xmlns="urn:zimbra"/></soap:Header><soap:Body>'
                    f'<AuthResponse xmlns="urn:zimbraAccount"><authToken>{TOKEN}</authToken>'
                    '<lifetime>172799999</lifetime><skin>harmony</skin></AuthResponse>'
                    '</soap:Body></soap:Envelope>', "application/soap+xml; charset=utf-8")
            else:
                self._send(500, ADMIN_FAULT.replace("service.AUTH_REQUIRED",
                           "account.AUTH_FAILED").replace("no valid authtoken present",
                           "authentication failed for [" + (acct.group(1) if acct else "") + "]"),
                           "application/soap+xml; charset=utf-8")
            return
        self._send(500, ADMIN_FAULT, "application/soap+xml; charset=utf-8")

    def _proxy(self, query):
        host = self.headers.get("Host", "")
        port = host.rsplit(":", 1)[1] if ":" in host and not host.endswith("]") else ""
        is_admin = port == "7071"
        cookie = self._cookies().get("ZM_ADMIN_AUTH_TOKEN" if is_admin else "ZM_AUTH_TOKEN")
        if not cookie:
            return self._send(401, jetty_error(401, "no authtoken cookie"))
        if cookie != TOKEN:
            return self._send(401, jetty_error(401, "unable to parse authtoken"))
        if is_admin and not VULN_MODE:
            return self._send(401, jetty_error(401, "permission denied"))
        target = (parse_qs(query).get("target") or [None])[0]
        if not target:
            return self._send(400, jetty_error(400, "Bad Request"))
        t = urlsplit(target)
        if not is_admin:
            # checkPermissionOnTarget: loopback / private hosts are refused
            if t.hostname in ("127.0.0.1", "localhost") or (t.hostname or "").startswith(("10.", "192.168.")):
                return self._send(403, jetty_error(403, "Forbidden"))
        if t.hostname in ("127.0.0.1", "localhost") and t.port == 7071 and t.path == "/service/admin/soap":
            return self._send(500, ADMIN_FAULT, "application/soap+xml; charset=utf-8")
        return self._send(404, jetty_error(404, "Not Found"))

    def do_GET(self):
        path, _, query = self.path.partition("?")
        self._body()
        if path == "/service/proxy":
            return self._proxy(query)
        self._send(404, jetty_error(404, "Not Found"))

    def do_POST(self):
        path, _, query = self.path.partition("?")
        body = self._body()
        if path == "/service/soap":
            return self._soap(body)
        if path == "/service/proxy":
            return self._proxy(query)
        self._send(404, jetty_error(404, "Not Found"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
