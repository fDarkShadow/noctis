#!/usr/bin/env python3
"""WSN Software Directory 6.0.6 includes/prestart.php path disclosure mock (CVE-2011-3820).

WSN_MODE=vuln      index.php has the directory title; includes/prestart.php prints the PHP error.
WSN_MODE=patched   index.php has the title; includes/prestart.php answers 404.
WSN_MODE=reflect   any path is echoed back (no real error text, no title).
WSN_MODE=notitle   prestart.php prints the error but index.php lacks the product title.
WSN_DIR            install folder (default /wsnsd; "" = web root).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WSN_MODE", "patched")
DIR = os.environ.get("WSN_DIR", "/wsnsd")
ERR = ("<br />\n<b>Warning</b>:  require_once(scriptinfo.php) [<a href='function.require-once'>"
       "function.require-once</a>]: failed to open stream: No such file or directory in "
       "<b>/var/www/html%s/includes/prestart.php</b> on line 3<br />\n"
       "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
       "Failed opening required 'scriptinfo.php' (include_path='.:/usr/share/php') in "
       "<b>/var/www/html%s/includes/prestart.php</b> on line 3<br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "reflect":
            self._send(200, "<html>you requested %s</html>" % path)
        elif path == DIR + "/index.php" and MODE != "notitle":
            self._send(200, "<html><head><title>Software Directory </title></head><body>home</body></html>")
        elif path == DIR + "/index.php":
            self._send(200, "<html><head><title>Other</title></head></html>")
        elif path == DIR + "/includes/prestart.php" and MODE in ("vuln", "notitle"):
            self._send(200, ERR % (DIR, DIR))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
