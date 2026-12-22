#!/usr/bin/env python3
# PAN-OS GlobalProtect prelogin mock. PANOS_CAS_VERSION sets the build in the CAS token; PANOS_CAS=no answers a SAML portal.
import base64, json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VERSION = os.environ.get("PANOS_CAS_VERSION", "11.1.15")
CAS = os.environ.get("PANOS_CAS", "yes")


def prelogin():
    b64u = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    token = b64u({"alg": "RS256"}) + "." + b64u({"PanOSversion": VERSION, "iss": "noctis-mock"}) + ".c2ln"
    form = '<html><body><form method="POST"><input type="hidden" name="Token" value="%s"></form></body></html>' % token
    req = base64.b64encode(form.encode()).decode() if CAS == "yes" else base64.b64encode(b"<html>saml</html>").decode()
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<prelogin-response>\n<status>Success</status>\n<msg></msg>\n"
            "<cas-auth>%s</cas-auth>\n<saml-auth-method>POST</saml-auth-method>\n<saml-request>%s</saml-request>\n"
            "</prelogin-response>\n" % (CAS, req))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        ok = self.path == "/global-protect/prelogin.esp"
        body = (prelogin() if ok else "Not found").encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "application/xml" if ok else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
