#!/usr/bin/env python3
"""ZITADEL mock: SCIM API (CVE-2026-32130), Login V2 session cookie
(CVE-2026-109373), SAML attribute query (CVE-2026-155593) and Login V2 forwarded
host (CVE-2025-67494) and logout redirect (CVE-2025-67495)."""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("ZITADEL_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self):
        # MODE vuln trusts the unsigned "sessions" cookie, patched ignores it, open = /signedin always fails.
        url = urlsplit(self.path)
        entries = []
        if MODE == "vuln":
            for part in (self.headers.get("Cookie") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "sessions":
                    entries = json.loads(unquote(value))
        page = '<html><script src="/ui/v2/login/_next/static/chunks/main.js"></script>'
        if url.path == "/ui/v2/login/signedin":
            sid = parse_qs(url.query).get("sessionId", [""])[0]
            if MODE == "open" or any(e["id"] == sid for e in entries):
                page += r'<script>self.__next_f.push([1,"1:E{\"digest\":\"2854744128\"}"])</script>'
        elif url.path == "/ui/v2/login/accounts":
            page += "".join("<span>%s</span>" % e["loginName"] for e in entries)
        else:
            return self._send(404, "Not Found")
        self._send(200, page + "</html>", "text/html")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/saml/v2/attribute":
            return self._send(404, "404 page not found\n")
        # "error" is another server failing on the same request.
        if MODE == "vuln":
            return self._send(500, "failed to find registered serviceprovider: ID=QUERY-HeOcis2511 "
                              "Message=Errors.App.NotFound Parent=(sql: no rows in result set)\n")
        if MODE == "error":
            return self._send(500, "Internal Server Error\n")
        self._send(404, "404 page not found\n")

    def _loginname(self):
        # CVE-2025-67494: vuln calls the host named in x-zitadel-forward-host, patched never does.
        # ZITADEL_BUILD is the Next.js build id of the release (4.7.0 vuln, 4.7.1 patched).
        build = os.environ.get("ZITADEL_BUILD") or (
            "qCr6YRkTrYFYEMFUpnY57" if MODE == "vuln" else "ucMhoO7_Do2H1LApWGXVy")
        forward = self.headers.get("x-zitadel-forward-host")
        if MODE == "vuln" and forward:
            url = forward if forward.startswith("http://") else "https://" + forward
            try:
                urllib.request.urlopen(urllib.request.Request(
                    url + "/zitadel.settings.v2.SettingsService/GetBrandingSettings", data=b"",
                    headers={"Authorization": "Bearer mock-login-token"}), timeout=5).close()
            except OSError:
                pass
        self._send(200, '<html><script src="/ui/v2/login/_next/static/chunks/main.js"></script>'
                   r'<script>self.__next_f.push([1,"0:{\"b\":\"%s\"}"])</script></html>' % build,
                   "text/html")

    def _logout(self):
        # CVE-2025-67495: vuln hands post_logout_redirect_uri to the client component, fixed releases do not.
        # Both echo the query in the router state. "echo" is another application printing the same field.
        # 4.0.0 to 4.0.2 only read the _uri name, so that is the one served.
        value = parse_qs(urlsplit(self.path).query).get("post_logout_redirect_uri", [""])[0]
        prop = value if MODE in ("vuln", "echo") else "$undefined"
        flight = "1:" + json.dumps({"query": {"post_logout_redirect_uri": value}}, separators=(",", ":"))
        flight += json.dumps({"sessions": [], "postLogoutRedirectUri": prop}, separators=(",", ":"))
        head = "" if MODE == "echo" else '<script src="/ui/v2/login/_next/static/chunks/main.js"></script>'
        self._send(200, "<html>%s<script>self.__next_f.push([1,%s])</script></html>"
                   % (head, json.dumps(flight).replace("<", "\\u003c")), "text/html")

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/ui/v2/login/logout":
            return self._logout()
        if self.path.split("?", 1)[0] == "/ui/v2/login/loginname":
            return self._loginname()
        if self.path.startswith("/ui/v2/login/"):
            return self._login()
        raw = self.path.split("?", 1)[0]
        parts = unquote(raw).split("/")
        if len(parts) != 5 or parts[1:3] != ["scim", "v2"] or parts[4] != "Users":
            return self._send(404, "Not Found")
        # "open" (no authentication anywhere) is another problem: the normal path must be refused.
        if MODE == "open" or (MODE == "vuln" and "%" in raw):
            return self._send(200, '{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],'
                              '"totalResults":0,"Resources":[]}', "application/scim+json")
        self._send(401, '{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],'
                   '"detail":"auth header missing","status":"401"}', "application/scim+json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
