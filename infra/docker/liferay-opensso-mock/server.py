#!/usr/bin/env python3
# vuln: the OpenSSO test page runs for visitors and connects to the given addresses (7.4.3.132)
# patched: the page renders nothing to a visitor (2025.Q1.5)
# other: unrelated site that answers 200 with the same text on every path
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LIFERAY_OPENSSO_MODE", "patched")
PAGE = "/o/portal-settings-authentication-opensso-web/com.liferay.portal.settings.web/test_opensso.jsp"
FAILED = "Liferay has failed to connect to the OpenSSO server. Please check your configuration."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=ISO-8859-1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<html>OpenSSO documentation portal</html>")
        if url.path != PAGE:
            return self._send(404, "Not found")
        if MODE != "vuln":
            return self._send(200, "\n\n")
        for target in parse_qs(url.query).get("openSsoLoginURL", []):
            if target.startswith(("http://", "https://")):
                try:
                    urllib.request.urlopen(target, timeout=5).close()
                except OSError:
                    pass
        self._send(200, FAILED)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
