#!/usr/bin/env python3
# SuiteCRM login page (default_user_name) and legacy iCal server, before and after their fixes.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SUITECRM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "vuln_subdir":
            if not path.startswith("/legacy/"):
                return self._send(404, "Not found")
            path = path.removeprefix("/legacy")
        query = parse_qs(url.query)
        # "other" is SugarCRM CE: same code, no SuiteCRM on its login page
        product = "SugarCRM" if MODE == "other" else "SuiteCRM"
        if path == "/ical_server.php":
            dav = [("X-Dav-Powered-By", "PHP class: HTTP_WebDAV_Server_iCal")]
            if MODE == "patched" and "key" not in query:
                return self._send(403, "", dav)
            return self._send(200, f"BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//{product}//{product} Calendar//EN\n"
                                   "BEGIN:VFREEBUSY\nORGANIZER;CN= :VFREEBUSY\nEND:VFREEBUSY\nEND:VCALENDAR\n", dav)
        if path != "/index.php":
            return self._send(404, "Not found")
        name = query.get("default_user_name", [""])[0]
        if MODE == "patched":
            name = html.escape(html.escape(name))
        else:
            # AntiXSS drops the script element and leaves the rest decoded
            name = name.replace("<script></script>", "") if "<script" in name else html.escape(name)
        self._send(200, f"<html><head><title>{product}</title></head><body>{product}\n"
                        f"<input type=\"text\" id=\"user_name\" name=\"user_name\" value='{name}' autocomplete=\"off\">"
                        "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
