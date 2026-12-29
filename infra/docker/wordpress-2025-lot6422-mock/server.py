#!/usr/bin/env python3
"""WordPress mock for lot 6422: eRoom (CVE-2025-49919), AppExperts (CVE-2025-53218),
WP Gmail SMTP (CVE-2025-53232). LOT6422_VARIANT: guess (meeting not linked), nomeeting,
notoken, routeoff, otherproduct, catchall,
nosecret."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6422_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6422_VARIANT", "")

READMES = {
    "eroom-zoom-meetings-webinar": ("eRoom - Zoom Meetings & Webinar", "1.5.6" if VULN else "1.5.7"),
    "appexperts": ("APPExperts - Mobile App Builder for WordPress", "1.4.5" if VULN else "1.4.6"),
    "wp-gmail-smtp": ("WP Gmail SMTP", "1.0.7" if VULN else "1.0.8"),
}


def meeting_page():
    secrets = ""
    if VULN and VARIANT != "nosecret":
        secrets = ("var API_KEY = 'LabSdkKey';\n\tvar SECRET_KEY = 'LabSdkSecret';\n"
                   "\tvar meeting_password = 'Lab\\'Pass';\n")
    return ("<!DOCTYPE html>\n<head><title>Lab meeting</title></head><body><script>\n\t" + secrets +
            "\tvar endpoint = '/wp-admin/admin-ajax.php?action=stm_zoom_meeting_sign';\n</script></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, "<html><body><a href='/zoom/a/'>meeting</a> " + self.path +
                              " app_token_is_found wp-content/</body></html>")
        rest = query.get("rest_route", [""])[0] or url.path.removeprefix("/wp-json")
        if rest == "/app-expert/v1/settings/get_app_token":
            return self._token()
        for slug, (name, version) in READMES.items():
            if url.path == f"/wp-content/plugins/{slug}/readme.txt":
                if VARIANT == "otherproduct":
                    name = "WP Mail SMTP by WPForms"
                return self._send(200, f"=== {name} ===\nStable tag: {version}\n", "text/plain")
        meeting = url.path == "/zoom-meetings/lab-meeting/" or query.get("p") == ["7"]
        if meeting and VARIANT not in ("nomeeting", "otherproduct"):
            if query.get("show_meeting") == ["1"]:
                return self._send(200, meeting_page())
            return self._send(200, '<html><body class="single single-stm-zoom postid-7">Lab meeting</body></html>')
        if url.path == "/":
            link = "" if VARIANT in ("guess", "nomeeting", "otherproduct") else (
                '<a href="/zoom-meetings/lab-meeting/">Lab meeting</a>')
            return self._send(200, '<html><head><link rel="stylesheet" href="/wp-content/themes/t/style.css">'
                                   f"</head><body>{link}</body></html>")
        return self._send(404, "Not found")

    def _token(self):
        if VARIANT in ("routeoff", "otherproduct"):
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if not VULN:
            return self._send(401, '{"code":"rest_forbidden","data":{"status":401}}', "application/json")
        found = VARIANT != "notoken"
        return self._send(200, json.dumps({
            "code": "app_token_is_found" if found else "app_token_is_not_found",
            "message": "App Token is found" if found else "App Token is Not found",
            "data": {"status": 200 if found else 401, "app_token": "LabAppToken" if found else ""},
        }), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
