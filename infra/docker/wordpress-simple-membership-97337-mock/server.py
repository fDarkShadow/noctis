#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("SWPM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # modes: vuln | patched | noreadme (4.8.3, readme blocked) | translated (4.8.3, localised message)
        #        | catchall (every page quotes the error message, no plugin)
        path, _, query = self.path.partition("?")
        if MODE == "catchall":
            return self._send(200, "<p>Cannot find member account.</p>")
        if path == "/wp-content/plugins/simple-membership/readme.txt":
            if MODE == "noreadme":
                return self._send(404, "Not found")
            version = "4.8.4" if MODE == "patched" else "4.8.3"
            return self._send(200, "=== Simple Membership ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n- Release.\n" % (version, version), "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        if "swpm_resend_activation_email=1" in query:
            if MODE == "patched":
                return self._send(500, '<div class="swpm_temporary_msg">If this account needs activation, an email will be sent to its registered address.</div>')
            if MODE == "translated":
                return self._send(500, "<p>Compte membre introuvable.</p>")
            return self._send(500, "Cannot find member account.<!DOCTYPE html><title>WordPress &rsaquo; Error</title>")
        self._send(200, "<html><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
