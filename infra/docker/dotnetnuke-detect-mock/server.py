#!/usr/bin/env python3
"""DotNetNuke (DNN) detection mock (no CVE).

DNNDET_MODE
  vuln     GET / and /default.aspx return a DNN home page (DesktopModules + DnnModule markers)
  default  only /default.aspx returns the DNN home page
  space    only "/DotNetNuke Website/" returns the DNN home page
  subdir   only /dnnarticle/ returns a DNN page (id="dnn_" + class="DnnModule")
  wizard   only /DotNetNuke/Install/InstallWizard.aspx answers ("DotNetNuke Installation Wizard")
  license  only /cms/DesktopModules/AuthenticationServices/OpenID/license.txt answers
  patched  nothing recognisable (404)
  echo     every path returns the DNN home page (the control request must suppress it)
  partial  200 pages mentioning DotNetNuke without any second marker
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("DNNDET_MODE", "patched")
HOME = ('<html><head><title>Home</title><meta name="generator" content="DotNetNuke" /></head>'
        '<body><script src="/DesktopModules/Foo/foo.js"></script><div class="DnnModule">x</div></body></html>')
SUB = '<html><body><div id="dnn_ctr1" class="DnnModule DnnModule-Html">x</div></body></html>'
WIZ = "<html><body><h1>DotNetNuke Installation Wizard</h1></body></html>"
LIC = "DotNetNuke Open ID license text, see http://www.dotnetnuke.com for details"
LIC_PATH = "/cms/DesktopModules/AuthenticationServices/OpenID/license.txt"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if MODE == "echo":
            return self._send(200, HOME)
        if MODE == "vuln" and path in ("/", "/default.aspx"):
            return self._send(200, HOME)
        if MODE == "default" and path == "/default.aspx":
            return self._send(200, HOME)
        if MODE == "space" and path == "/DotNetNuke Website/":
            return self._send(200, HOME)
        if MODE == "subdir" and path == "/dnnarticle/":
            return self._send(200, SUB)
        if MODE == "wizard" and path == "/DotNetNuke/Install/InstallWizard.aspx":
            return self._send(200, WIZ)
        if MODE == "license" and path == LIC_PATH:
            return self._send(200, LIC)
        if MODE == "partial" and path in ("/", "/default.aspx"):
            return self._send(200, "<html><body>Built with DotNetNuke? no, a plain page.</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
