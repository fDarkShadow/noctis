#!/usr/bin/env python3
"""MyNET pages reflecting msg/msgtipo and parameter names (CVE-2024-35321 / 40317). Modes (MOCK_MODE): vuln, patched (escaped), other (same reflection, another product), subdir (vuln under /MyNet), dquote (parameter names inside a double-quoted string)."""
import os
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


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
        if parts.path not in (prefix + "/", prefix + "/MyNetFormBD.asp"):
            return self._send(404, "Not found")
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        query = dict(pairs)

        def js(value):
            if MODE == "patched":
                return value.replace("\\", "\\\\").replace("'", "\\'")
            return value

        if parts.path.endswith("MyNetFormBD.asp"):
            known = ("formato", "intmenu", "semuser", "primeirachamada")
            extra = "&".join(k for k, _ in pairs if k not in known)
            q = '"' if MODE == "dquote" else "'"
            script = "abrir(" + q + "MyNetFormBD.asp?" + js(extra) + q + ");"
        else:
            script = "showMessage('" + js(query.get("msg", "")) + "', '" + js(query.get("msgtipo", "")) + "');"
        title = "Other portal" if MODE == "other" else "MyNET"
        asset = "portal.js" if MODE == "other" else "MyNetScripts.js"
        self._send(200, "<html><head><title>" + title + "</title><script src=\"" + asset + "\"></script></head>\n<body>\n"
                        "<script type=\"text/javascript\">\n" + script + "\n</script>\n</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
