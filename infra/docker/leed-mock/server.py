#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LEED_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")

HOME = ('<!doctype html><html><head><title>Leed</title></head><body>'
        '<h1 class="logo" id="title"><a href="./">L<i>eed</i></a><div class="versionBloc">%s&nbsp;stable</div></h1>'
        '<p>Leed "Light Feed" | <a href="http://blog.idleman.fr">Idleman</a></p></body></html>')
NO_URL = '<br />\n<b>Warning</b>:  Undefined array key "zip"<br />\n["Pas d\'url renseign\\u00e9e."]'
NO_LOGIN = '{"status":"noconnect","texte":"Vous devez \\u00eatre connect\\u00e9 pour effectuer cette action."}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            # A catch-all that echoes the installer message everywhere.
            return self._send(200, "<html><title>Portal</title>" + NO_URL + "</html>")
        if self.path == "/":
            if VARIANT == "old":
                # Releases up to 1.8.1 print "1.6" and must not be probed.
                return self._send(200, HOME % "1.6")
            return self._send(200, HOME % ("1.16.0" if MODE == "vuln" else "1.16.1"))
        if self.path == "/action.php?action=installPlugin":
            if VARIANT == "blocked":
                return self._send(403, "Forbidden")
            return self._send(200, NO_URL if MODE == "vuln" else NO_LOGIN)
        if self.path.startswith("/action.php"):
            return self._send(200, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
