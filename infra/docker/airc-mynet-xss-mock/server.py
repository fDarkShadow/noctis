#!/usr/bin/env python3
"""MyNET home page reflecting src and msg (CVE-2024-25812 / 25814). Modes (MYNET_MODE): vuln, patched (encoded), other (same reflection, another product), subdir (vuln under /MyNet), inert (msg outside any script),
backslash (quotes escaped, backslashes not), dquoted (msg in a double-quoted string that escapes double quotes)."""
import os
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MYNET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        prefix = "/MyNet" if MODE == "subdir" else ""
        if parts.path != prefix + "/":
            return self._send(404, "Not found")
        query = parse_qs(parts.query)
        src = query.get("src", [""])[0]
        msg = query.get("msg", [""])[0]
        if MODE == "patched":
            src = html.escape(src, quote=True)
            msg = msg.replace("\\", "\\\\").replace("'", "\\'")
        page = "Other portal" if MODE == "other" else "MyNET"
        asset = "portal.js" if MODE == "other" else "MyNetScripts.js"
        if MODE == "backslash":
            msg = msg.replace("'", "\\'")
        if MODE == "inert":
            shown = "<p>'" + html.escape(msg, quote=False) + "'</p>"
        elif MODE == "dquoted":
            shown = "<script>\nvar m = \"" + msg.replace("\\", "\\\\").replace('"', '\\"') + "\";\n</script>"
        else:
            shown = "<script type=\"text/javascript\">\nshowMessage('" + msg + "', 'info');\n</script>"
        self._send(200, "<html><head><title>" + page + "</title><script src=\"" + asset + "\"></script></head>\n<body>\n"
                        "<input type=\"hidden\" name=\"src\" value=\"" + src + "\">\n" + shown + "\n</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
