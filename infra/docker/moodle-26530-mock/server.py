#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOODLE_26530_MODE", "patched")
PATH = "/lib/requirejs.php/-1/core_question/filter.js"

VULN = ('define("core_question/filter",["exports","core/datafilter"],(function(_exports,_datafilter){'
        'const e={extraparams:extraparams};const viewData={extraparams:extraparams,cmid:cmid};}));\n')
FIXED = ('define("core_question/filter",["exports","core/datafilter"],(function(_exports,_datafilter){'
         'const viewData={extraparams:JSON.stringify(extraparams),cmid:cmid};}));\n')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/javascript; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        if MODE == "subdir_vuln" and path.startswith("/moodle/"):
            self._send(200, VULN) if path == "/moodle" + PATH else self._send(404, "Not found", "text/plain")
        elif MODE == "vuln" and path == PATH:
            self._send(200, VULN)
        elif MODE == "patched" and path == PATH:
            self._send(200, FIXED)
        elif MODE == "other":
            # A catch-all server that answers every path with the same page.
            self._send(200, '<h1>Welcome</h1><script>define("app",[],function(){});</script>', "text/html")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
