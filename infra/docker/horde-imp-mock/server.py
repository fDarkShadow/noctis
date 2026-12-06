#!/usr/bin/env python3
# Mock for Horde IMP 2.2.x / Horde 1.2.x status.php3 reflected cross-site
# scripting (CVE-2002-0181, BID 4444, fixed in IMP 2.2.8 / Horde 1.2.8).
#
# The IMP 2.2 source is no longer reachable from the sandbox (ftp.horde.org,
# sources.debian.org and snapshot.debian.org are refused). The mock follows the
# CVE record and the advisories: status.php3 prints its "script" request
# parameter into the page without HTML escaping. The payload the feed sends
# has no quote, so magic_quotes_gpc (on in PHP 3/4 defaults) changes nothing.
#
# IMP_MODE
#   vuln      : status.php3 prints "script" as-is (IMP <= 2.2.7).
#   patched   : status.php3 HTML-escapes it (IMP 2.2.8 htmlspecialchars()).
#   reflector : not IMP — every *.php3 path, existing or not, prints all its
#               parameters decoded and unescaped (generic reflector, must not
#               be reported thanks to the feed's absent-script control).
# IMP_DIR   folder of the install, default /imp (e.g. "" for the web root,
#           /horde for a Horde 1.2 status.php3).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("IMP_MODE", "patched")
DIR = os.environ.get("IMP_DIR", "/imp")
STATUS = DIR + "/status.php3"

PAGE = """<html>
<head>
<title>IMP: Status</title>
<script language="JavaScript" type="text/javascript">
<!--
function reloadParent() {{ parent.location = '{script}'; }}
// -->
</script>
</head>
<body bgcolor="#ffffff" text="#000000">
<font face="Helvetica,Arial" size="2">IMP 2.2.{minor} &mdash; status for {script}</font>
</body>
</html>
"""

NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.23"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/4.1.2")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        params = dict(parse_qsl(parts.query, keep_blank_values=True))

        if MODE == "reflector":
            if path.endswith(".php3"):
                shown = " ".join(params.values())
                self._send(200, "<html><body>Request: " + shown + "</body></html>")
            else:
                self._send(404, NOT_FOUND)
            return

        if path == STATUS:
            script = params.get("script", "")
            if MODE == "vuln":
                self._send(200, PAGE.format(script=script, minor="7"))
            else:
                self._send(200, PAGE.format(script=html.escape(script), minor="8"))
            return

        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
