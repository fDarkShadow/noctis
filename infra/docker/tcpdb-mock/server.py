#!/usr/bin/env python3
"""TCPDB mock — user/ administration pages without authentication (CVE-2009-1670).

TCPDB 3.8 and earlier serve user/index.php, the user administration page, to
anonymous visitors, who can then add an administrator account (exploit-db
8626: "go to /path/user, add admin"). The TCPDB source is no longer published,
so the pages below are reconstructed: main.php names the product and version
("TCPDB version <x.y>", what version checks read) and user/index.php lists the
accounts with edit/delete links and an "add user" form with a level field.

Modes (TCPDB_MODE):
  vuln          TCPDB 3.8, user/index.php open to anonymous requests.
  vuln_hidden   main.php names TCPDB without a version; user/ open.
  vuln_list     TCPDB 3.8, user/ open; the page has no level field, only the
                account list (index.php?action=edit&id=N links) and the
                add-user form.
  vuln_noproof  TCPDB 3.8, user/index.php missing (404) -> only the version
                fallback can fire.
  patched       TCPDB 3.8 with the user/ area locked down: user/index.php shows
                a plain login form (with a "group" select, which is not an
                access-level field of an admin page).
  redirect      TCPDB 3.8, user/ redirects anonymous requests to the login.
  locked        TCPDB 3.8, user/ refused with 403 (e.g. HTTP auth in front).
  catchall      TCPDB 3.8 behind a front controller that answers every page
                under user/ with the admin page (the feed's control must
                suppress it).
  other         not TCPDB: generic PHP site whose user/ page is an admin page
                (proves the product gate).
TCPDB_DIR (default "/tcpdb") is the install directory; "" means the web root.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("TCPDB_MODE", "patched")
BASE = os.environ.get("TCPDB_DIR", "/tcpdb").rstrip("/")
VERSION = "" if MODE in ("vuln_hidden", "other") else "3.8"

ADMIN_PAGE = (
    "<html><head><title>User Manager</title></head><body>\n"
    "<h2>Users</h2>\n<table>\n"
    "<tr><th>Username</th><th>Level</th><th></th></tr>\n"
    "<tr><td>admin</td><td>Administrator</td><td>"
    "<a href=\"edit.php?id=1\">Edit</a> <a href=\"delete.php?id=1\">Delete</a></td></tr>\n"
    "</table>\n<h3>Add user</h3>\n"
    "<form method=\"post\" action=\"add.php\">\n"
    "Username: <input type=\"text\" name=\"username\"><br>\n"
    "Password: <input type=\"password\" name=\"password\"><br>\n"
    "Level: <select name=\"level\"><option value=\"1\">Administrator</option>"
    "<option value=\"2\">User</option></select><br>\n"
    "<input type=\"submit\" value=\"Add\"></form>\n</body></html>"
)

# Same page without the level field and with front-controller record links:
# only the action=edit/delete links mark it as an admin page.
LIST_PAGE = ADMIN_PAGE.replace(
    "Level: <select name=\"level\"><option value=\"1\">Administrator</option>"
    "<option value=\"2\">User</option></select><br>\n", "").replace(
    "edit.php?id=1", "index.php?action=edit&amp;id=1").replace(
    "delete.php?id=1", "index.php?action=delete&amp;id=1")

LOGIN_PAGE = (
    "<html><head><title>Login</title></head><body>\n"
    "<form method=\"post\" action=\"../login.php\">\n"
    "Username: <input type=\"text\" name=\"username\"><br>\n"
    "Password: <input type=\"password\" name=\"password\"><br>\n"
    "Group: <select name=\"group\"><option>Staff</option></select><br>\n"
    "<input type=\"submit\" value=\"Login\"></form>\n</body></html>"
)


def main_page():
    if MODE == "other":
        return "<html><head><title>My Site</title></head><body>Welcome</body></html>"
    ver = "TCPDB version %s" % VERSION if VERSION else "TCPDB"
    return (
        "<html><head><title>TCPDB</title></head><body>\n"
        "<div id=\"menu\"><a href=\"main.php\">Home</a> | "
        "<a href=\"search.php\">Search</a></div>\n"
        "<p>Welcome to the database.</p>\n"
        "<div id=\"footer\">Powered by %s</div>\n</body></html>" % ver
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == BASE + "/main.php":
            self._send(200, main_page())
        elif path in (BASE + "/user/index.php", BASE + "/user/"):
            if MODE in ("vuln", "vuln_hidden", "other", "catchall"):
                self._send(200, ADMIN_PAGE)
            elif MODE == "vuln_list":
                self._send(200, LIST_PAGE)
            elif MODE == "patched":
                self._send(200, LOGIN_PAGE)
            elif MODE == "redirect":
                self._send(302, "", extra={"Location": BASE + "/login.php"})
            elif MODE == "locked":
                self._send(403, "<h1>Forbidden</h1>")
            else:
                self._send(404, "<h1>Not Found</h1>")
        elif MODE == "catchall" and path.startswith(BASE + "/user/"):
            self._send(200, ADMIN_PAGE)
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
