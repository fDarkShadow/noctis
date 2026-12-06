#!/usr/bin/env python3
"""Mock for Atlassian Crowd pdkinstall unauthenticated RCE (CVE-2019-11580).

Reproduces the replies of the real pdkinstall servlet filter
(com.atlassian.pdkinstall.PdkInstallFilter in pdkinstall-plugin-0.4.jar, read
from the Crowd 3.4.3 image) in front of /crowd/admin/uploadplugin.action, with
Tomcat 8.5's error report page around sendError() messages:

  non-POST                             -> 400 "Requires post"
  POST, multipart, no file_* part      -> 400 "Missing plugin file"
  POST, multipart, file_* part         -> 400 "Unable to install plugin:" (text/plain;
                                          the mock never installs anything)
  POST, not multipart                  -> 400 "Unable to install plugin:" (the real filter
                                          builds a temp jar from fileName_* params and
                                          hands it to the plugin installer)

Pure string handling only: nothing is written, executed or installed.

Modes (CROWD_MODE):
  vuln     pdkinstall enabled (the replies above)
  patched  pdkinstall absent (3.4.4+): 404 "There is no Action mapped for action
           name uploadplugin.", as real Crowd answers
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CROWD_MODE", "patched")

PDK_PATH = "/crowd/admin/uploadplugin.action"

TOMCAT_ERROR = (
    '<!doctype html><html lang="en"><head><title>HTTP Status {code} – {reason}</title></head>'
    "<body><h1>HTTP Status {code} – {reason}</h1><hr class=\"line\" />"
    "<p><b>Type</b> Status Report</p><p><b>Message</b> {message}</p>"
    "<p><b>Description</b> {desc}</p><hr class=\"line\" /><h3>Apache Tomcat/8.5.34</h3></body></html>"
)
DESC_400 = ("The server cannot or will not process the request due to something that is "
            "perceived to be a client error (e.g., malformed request syntax, invalid request "
            "message framing, or deceptive request routing).")
DESC_404 = ("The origin server did not find a current representation for the target resource "
            "or is not willing to disclose that one exists.")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _tomcat_error(self, code, message):
        reason, desc = ("Bad Request", DESC_400) if code == 400 else ("Not Found", DESC_404)
        self._send(code, TOMCAT_ERROR.format(code=code, reason=reason, message=message, desc=desc))

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return ""
        return self.rfile.read(length).decode("utf-8", errors="replace")

    def _path(self):
        return self.path.split("?", 1)[0]

    def _handle(self, method):
        body = self._read_body() if method == "POST" else ""
        if self._path() == PDK_PATH:
            if MODE != "vuln":
                self._tomcat_error(404, "There is no Action mapped for action name uploadplugin.")
                return
            if method != "POST":
                self._tomcat_error(400, "Requires post")
                return
            ctype = self.headers.get("Content-Type", "")
            if not ctype.lower().startswith("multipart/") or re.search(
                r'Content-Disposition:[^\r\n]*name="file_[^"]*"[^\r\n]*filename=', body, re.I
            ):
                # A file part (or a non-multipart POST) reaches the plugin installer;
                # an inert jar fails to load.
                self._send(400, "Unable to install plugin:\n\t - No plugin loader could load the artifact\n",
                           ct="text/plain;charset=ISO-8859-1")
                return
            self._tomcat_error(400, "Missing plugin file")
            return
        if self._path() in ("/", "/crowd", "/crowd/"):
            self._send(302, "", extra={"Location": "/crowd/console/login.action"})
            return
        self._tomcat_error(404, "There is no Action mapped for action name {}.".format(
            self._path().rsplit("/", 1)[-1].replace(".action", "")))

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
