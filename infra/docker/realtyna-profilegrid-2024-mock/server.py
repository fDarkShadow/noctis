#!/usr/bin/env python3
"""WordPress mock: ProfileGrid, Realtyna WPL, Automatic, CRM Perks Forms and WP Travel Engine.
WP_PRODUCT picks one, WP_VARIANT is "", "other", "noreadme", "nogroups" or "passwdall",
WP_DIR a sub-directory install. No state: nothing can be changed."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
VARIANT = os.environ.get("WP_VARIANT", "")
DIR = os.environ.get("WP_DIR", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"

# folder, readme file, title, vulnerable version, fixed version
READMES = {
    "profilegrid": ("profilegrid-user-profiles-groups-and-communities", "readme.txt",
                    "ProfileGrid \u2013 User Profiles, Memberships, Groups and Communities", "5.7.8", "5.7.9"),
    "realtyna": ("real-estate-listing-realtyna-wpl", "readme.txt",
                 "Realtyna Organic IDX plugin + WPL Real Estate", "4.14.4", "4.14.8"),
    "crmperks": ("crm-perks-forms", "readme.txt", "CRM Perks Forms - Wordpress Form Builder", "1.1.4", "1.1.5"),
    "wpte": ("wp-travel-engine", "README.txt",
             "WP Travel Engine - Best Travel Booking WordPress Plugin", "5.7.9", "5.8.0"),
}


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

    def _route(self, form):
        url = urlparse(self.path)
        if DIR and not url.path.startswith(DIR + "/"):
            return self._send(404, "Not found")
        path = url.path[len(DIR):]
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        link = query.get("link", "")
        if VARIANT == "passwdall":
            return self._send(200, '{"link":"%s"}\n%s' % (link or "file:///x", PASSWD))
        if PRODUCT in READMES:
            slug, name, title, old, new = READMES[PRODUCT]
            if VARIANT == "other":
                title = "Another Plugin"
            if path == f"/wp-content/plugins/{slug}/{name}" and VARIANT != "noreadme":
                version = old if VULN else new
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n", "text/plain")
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if PRODUCT == "profilegrid" and path == "/wp-admin/admin-ajax.php" \
                and form.get("action") == "pm_get_all_groups":
            body = "<div class='pg-alert-warning pg-alert-info'>No group matches found.</div>"
            if VULN and VARIANT != "nogroups" and "' OR 7331>1337 AND group_name LIKE '" in form.get("search", ""):
                body = '<div class="pm-group pm-difl"><div class="pm-group-heading">Default User Group</div></div>'
            return self._send(200, body + '<div class="pm-groups-pagination"></div>')
        if PRODUCT == "realtyna" and query.get("wpl_function") == "get_total_results":
            total = "0"
            m = re.search(r"UNION SELECT (\d+)\*(\d+)", query.get("sf_tmin_price", ""))
            if VULN and m:
                total = str(int(m[1]) * int(m[2]))
            return self._send(200, '{"success":1,"total":"%s"}' % total)
        if PRODUCT == "automatic" and query.get("wp_automatic") == "download":
            if VULN and link == "file:///etc/passwd":
                return self._send(200, '{"link":"%s"}\n%s' % (link, PASSWD))
            if VULN:
                return self._send(200, '{"link":"%s"}\n' % link)
            return self._send(403, "Not allowed")
        self._send(404, "Not found")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        self._route({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
