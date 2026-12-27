#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Directus admin application: /admin/ and its main bundle, as served by 10.8.2 (version compiled in) and 10.8.3 (not).
MODE = os.environ.get("DIRECTUS_MODE", "patched")
VERSION = os.environ.get("DIRECTUS_VERSION", "10.8.2" if MODE == "vuln" else "")
# how the constant is compiled: store (up to 9.20), format (9.21 to 9.24), setup (9.25), renamed (10.1), default 10.x
LAYOUT = os.environ.get("DIRECTUS_LAYOUT", "")
OTHER = os.environ.get("DIRECTUS_OTHER")

PAGE = """<!doctype html><html lang="en"><head><base href="/admin/" /><title>Loading&hellip;</title>
<script type="module" crossorigin src="./assets/index.30e68daf.entry.js"></script>
</head><body><noscript><strong>We're sorry but %s doesn't work without JavaScript enabled. Please enable it to continue.</strong></noscript>
<div id="app"></div></body></html>""" % ("this app" if OTHER else "Directus")


def bundle():
    # a bundled library version must not be mistaken for the Directus one
    lib = 'const La="9.2.2",Ye=-1,Ue="en-US";'
    if not VERSION:
        return lib + 'const JJe=Wt({__name:"navigation",setup(n){const{t}=Dn(),i=[{icon:"database",name:t("settings_data_model")}]}})'
    if LAYOUT == "format":
        return lib + 'const MN="%s";function G4(e,t=0,n=["K","M","B","T"]){}' % VERSION
    if LAYOUT == "setup":
        return lib + ('var sQe=1,aQe="%s",oQe=Gt({setup(){const{t:e}=En(),'
                      't=[{icon:"public",name:e("settings_project")}]}})' % VERSION)
    if LAYOUT == "renamed":
        return lib + 'const n="%s",{t:e}=zn(),r=[{icon:"public",name:e("settings_project")}]' % VERSION
    if LAYOUT == "store":
        return lib + 'const ea="%s",ht=Ct({id:"appStore",state:()=>({sidebarOpen:!1})})' % VERSION
    return lib + ('const JJe=Wt({__name:"navigation",setup(n){const e="%s",{t}=Dn(),'
                  'i=[{icon:"database",name:t("settings_data_model")}]}})' % VERSION)


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/admin/":
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if self.path == "/admin/assets/index.30e68daf.entry.js":
            return self._send(200, bundle(), "application/javascript")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
