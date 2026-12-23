#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Gist list plus Git-over-HTTP. vuln authorises by ?service=; patched rejects a mismatching service.
# MOCK_VARIANT=external: external-url and a custom name, so links are absolute; not OpenGist; "open": every push is accepted (no control refusal).
VULN = os.environ.get("OPENGIST_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
EXTERNAL = "http://gist.example.invalid" if VARIANT == "external" else ""
GIST = "/alice/0123456789abcdef0123456789abcdef"


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/-/all" and VARIANT != "other":
            self._send(200, '<html><head><title>All gists - Snips</title>'
                            '<script>window.opengist_base_url = "%s";</script></head><body><a href="%s/-/login">Login</a>'
                            '<a href="%s/alice">alice</a><a href="%s%s">demo</a></body></html>'
                            % (EXTERNAL.replace("/", "\\/"), EXTERNAL, EXTERNAL, EXTERNAL, GIST))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path, _, query = self.path.partition("?")
        if path != GIST + "/git-receive-pack" or not self.headers.get("User-Agent", "").startswith("git/"):
            self._send(404, "Not found")
        elif VARIANT == "open" or (query == "service=git-upload-pack" and VULN):
            self._send(200, "", "application/x-git-receive-pack-result")
        elif query:
            self._send(400, "Invalid service parameter", "text/plain")
        else:
            self._send(401, "Requires authentication", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
