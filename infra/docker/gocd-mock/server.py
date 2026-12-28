#!/usr/bin/env python3
# Mock for GoCD CVE-2024-28866 (loading page redirect_to cross-site scripting).
#
# GOCD_MODE
#   vuln             : started 23.5.0 server with password authentication (anonymous login page).
#   noauth           : started 23.5.0 server without authentication (login page redirects to the dashboard).
#   patched          : started 24.1.0 server.
#   loading          : 23.5.0 while starting (503 loading page reading redirect_to).
#   loading-patched  : 24.1.0 while starting (503 loading page without redirect_to).
#   other            : unrelated server answering every path with a login page.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GOCD_MODE", "patched")

LOADING = """<!DOCTYPE html><html><head><title>GoCD server - Loading ...</title></head><body>
<span class="loader">GoCD server is starting. Please wait</span>
<button class="server-started" onclick="%s">GoCD Server Loaded - Click Here</button>
<script>
%s
</script></body></html>"""

REDIRECT = """  var redirectToLanding = function() {
    var locationData = window.location.search.match(/(\\?|&)redirect_to=([^&]+)(&|$)/);
    if (locationData === null) {
      window.location.reload(true);
    } else {
      window.location = decodeURIComponent(locationData[2]);
    }
  }"""

PAGE = """<!DOCTYPE html><html class="no-js"><head><title>Login - Go</title></head>
<body id="login_page-page"
      data-controller-name="login_page"
      data-current-gocd-version="%s"
      data-user-anonymous="true">
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html;charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "loading":
            return self._send(503, LOADING % ("window.redirectToLanding();", REDIRECT))
        if MODE == "loading-patched":
            return self._send(503, LOADING % ("window.location.reload(true);", "  // polls /go/api/v1/health"))
        if MODE == "other":
            return self._send(200, "<html><head><title>Login - Go</title></head><body>version 23.5.0</body></html>")
        if MODE == "noauth" and path == "/go/auth/login":
            return self._send(302, "", [("Location", "/go/pipelines")])
        if path not in ("/go/auth/login", "/go/pipelines"):
            return self._send(404, "Not found")
        self._send(200, PAGE % ("24.1.0-18867" if MODE == "patched" else "23.5.0-18179"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
