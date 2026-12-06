#!/usr/bin/env python3
"""Compaq Web-Based Management agent mock (CVE-2001-0374 — open HTTP proxy).

The agent's web server (Server: CompaqHTTPServer/…) also listens on 2301 inside the
container, like the real management port. Modes (COMPAQ_MODE):

  vuln     requests whose target is an absolute URI (`GET http://host:port/ HTTP/1.0`)
           are really forwarded: the mock opens the URL with urllib and relays the
           upstream reply (an unreachable upstream gives 502). Origin-form requests
           are served locally.
  patched  the authority of an absolute URI is ignored and its path is served
           locally, as an RFC-compliant origin server does — so
           `GET http://127.0.0.1:2301/` returns the agent's own home page although
           nothing was proxied. A check that only greps that reply for the home
           page marker reports this host; the feed's control request (absolute URI
           towards a closed port) also returns the home page here, so it does not.
  generic  forwarding proxy like `vuln`, but the Server header is not Compaq's: the
           feed's fingerprint gate keeps it from attributing CVE-2001-0374.
"""
import os
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("COMPAQ_MODE", "patched")

HOME = (
    "<html><head><title>Compaq WBEM Device Home</title></head>\n"
    "<body><h1>Compaq WBEM Device Home</h1>\n"
    "<script>var VersionCheck = \"4.2.0\";</script>\n"
    "<p>Compaq Insight Management Agents</p></body></html>\n"
)

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if MODE == "generic":
            return "Apache/2.4.58 (Unix)"
        return "CompaqHTTPServer/4.2"

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _local(self, path):
        if path in ("/", "/index.html"):
            self._send(200, HOME)
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def _forward(self, url):
        try:
            with _OPENER.open(url, timeout=5) as up:
                body = up.read(65536)
                self._send(up.status, body, up.headers.get("Content-Type", "text/html"))
        except urllib.error.HTTPError as e:
            self._send(e.code, e.read(65536) or b"")
        except Exception:
            self._send(502, "<html><body>Proxy Error: upstream unreachable</body></html>")

    def do_GET(self):
        path = self.path
        if path.lower().startswith(("http://", "https://")):
            if MODE in ("vuln", "generic"):
                self._forward(path)
                return
            # patched: origin server, the authority is ignored
            rest = path.split("://", 1)[1]
            slash = rest.find("/")
            path = rest[slash:] if slash >= 0 else "/"
        self._local(path)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    # The management port itself, so a forwarded `http://127.0.0.1:2301/` reaches
    # the agent like on a real host.
    try:
        agent = HTTPServer(("127.0.0.1", 2301), Handler)
        threading.Thread(target=agent.serve_forever, daemon=True).start()
    except OSError:
        pass  # already bound (several mocks sharing one network namespace)
    serve(Handler, HTTPServer)
