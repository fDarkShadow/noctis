#!/usr/bin/env python3
# Mock for CVE-2026-0284 (PAN-OS), CVE-2026-54695 (Pipecat) and CVE-2026-12595/7/8 (LoginPress Pro).
import base64, json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("LOT379_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT379_PRODUCT", "panos")
VARIANT = os.environ.get("LOT379_VARIANT", "")
VERSION = os.environ.get("LOT379_VERSION", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        {"panos": self.panos, "pipecat": self.pipecat, "loginpress": self.loginpress}[PRODUCT]()

    def panos(self):
        if self.path != "/global-protect/prelogin.esp" or VARIANT == "other":
            return self._send(404, "Not found")
        version = VERSION or ("11.1.13-h5" if VULN else "11.1.13-h9")
        b64u = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
        token = b64u({"alg": "RS256"}) + "." + b64u({"PanOSversion": version}) + ".c2ln"
        form = '<form method="POST"><input type="hidden" name="Token" value="%s"></form>' % token
        cas = "no" if VARIANT == "nocas" else "yes"
        self._send(200, "<prelogin-response>\n<status>Success</status>\n<cas-auth>%s</cas-auth>\n<saml-request>%s</saml-request>\n</prelogin-response>\n"
                   % (cas, base64.b64encode(form.encode()).decode()), "application/xml")

    def pipecat(self):
        if self.headers.get("Upgrade", "").lower() == "websocket":
            # vuln: only /ws; patched: token required; "noauth": fixed build left without authentication
            open_ = VARIANT == "catchall" or (self.path == "/ws" and VULN) or (VARIANT == "noauth" and self.path.startswith("/ws"))
            if VARIANT == "other" and self.path == "/ws":
                open_ = True
            self.close_connection = True
            if open_:
                self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            else:
                self.wfile.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        if self.path == "/openapi.json":
            title = "Mimic Pipecat Cloud's proxy."
            if VARIANT == "telephony":  # no WebRTC extra: only the status and webhook routes are documented
                title = "Return the transports supported by this runner instance."
            elif VARIANT == "old":
                title = "Handle telephony webhook and return XML response."
            elif VARIANT == "other":
                title = "Some API"
            return self._send(200, json.dumps({"openapi": "3.1.0", "paths": {"/status": {"get": {"description": title}}}}), "application/json")
        self._send(404, "Not found")

    def loginpress(self):
        version = VERSION or ("6.2.3" if VULN else "6.2.4")
        path = self.path.split("?")[0]
        if path == "/wp-login.php":
            if VARIANT == "other":  # free plugin only: no social login button
                return self._send(200, "<html><body class='login'><form id='loginform'></form></body></html>", "text/html")
            buttons = "".join("<a href='http://wp/wp-login.php?lpsl_login_id=%s_login&state=eA==' rel='nofollow'>Login with %s</a>" % (p, p)
                              for p in ("discord", "github", "spotify"))
            css = "<link rel='stylesheet' href='/wp-content/plugins/loginpress-pro/addons/social-login/assets/css/login.css?ver=%s'>" % version
            if VARIANT == "noasset":  # assets combined by a cache plugin
                css = ""
            return self._send(200, "<html><head>%s</head><body class='login'>%s</body></html>" % (css, buttons), "text/html")
        if path == "/wp-content/plugins/loginpress-pro/readme.txt":
            return self._send(200, "Hi there, We at WPBrigade welcomes you to our premium users family.\n\nLoginPress Pro\n\n== Changelog ==\n\n= %s - 2026-06-27 =\n* Fix.\n\n= 6.1.2 - 2026-01-26 =\n* Fix.\n" % version)
        self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
