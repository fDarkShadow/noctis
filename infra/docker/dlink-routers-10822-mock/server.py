#!/usr/bin/env python3
# Mock for D-Link DIR / DWR routers — CVE-2018-10822
# unauthenticated directory traversal: any absolute path after /uir// is served
# from the filesystem (incomplete fix of CVE-2017-6190).
#
# Modes (DLINK_UIR_MODE env):
#   vuln     — /uir//<path> is looked up in a tiny in-memory "filesystem"
#              (only /etc/passwd exists, with a fake crypt hash so the feed's
#              redaction is exercised); any other path → 404, like the device.
#   patched  — /uir/ traversal is refused (404) whatever the path.
#   catchall — a "cheating" responder that returns the passwd text with HTTP 200
#              for ANY /uir// path, existing or not. Proves the feed's per-run
#              negative control rejects catch-all replies.
#
# No real file I/O: the passwd content below is a constant.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DLINK_UIR_MODE", "patched")

LOGIN_PAGE = (
    "<html><head><title>D-LINK SYSTEMS, INC. | WIRELESS ROUTER | LOGIN</title></head>"
    "<body><div id=\"product\">Product Page: DWR-116</div>"
    "<form action=\"/log_in.htm\" method=\"post\"><input name=\"username\">"
    "<input type=\"password\" name=\"password\"></form></body></html>\n"
)

# Fake firmware passwd (hash is not a real credential).
FAKE_FS = {
    "/etc/passwd": (
        "root:$1$noctis$Zm9vYmFyMDEyMzQ1Njc4OQ:0:0:root:/root:/bin/sh\n"
        "admin:$1$noctis$YWRtaW5mYWtlaGFzaDAx:0:0:admin:/root:/bin/sh\n"
        "nobody:*:65534:65534:nobody:/var:/bin/false\n"
    ),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa/0.94.14rc21"
    sys_version = ""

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
        path = self.path.split("?", 1)[0]
        if path.startswith("/uir//"):
            target = path[len("/uir/"):]  # keeps the leading "/"
            if MODE == "vuln" and target in FAKE_FS:
                self._send(200, FAKE_FS[target], "application/octet-stream")
                return
            if MODE == "catchall":
                self._send(200, FAKE_FS["/etc/passwd"], "application/octet-stream")
                return
            self._send(404, "<html><body>404 Not Found</body></html>\n")
        elif path in ("/", "/index.htm", "/login.htm"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
