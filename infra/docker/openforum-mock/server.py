#!/usr/bin/env python3
"""Mock for CVE-2008-7066 — OpenForum 0.66 Beta profile.php authentication bypass.

Vuln (0.66 Beta): index.php hands out a "sessid" cookie and the forum takes the
logged-in identity from the client-side "userid" cookie. profile.php?user=<u>
shows <u>'s profile edit form (hidden update=1, e-mail input, signature textarea
— the fields the public PoC, EDB-7291, parses) when the userid cookie equals <u>,
else the public profile view. The form POST (update=1) is accepted only from the
same forged identity and is answered with "<br>updated<br>" without storing
anything.
Patched (0.72+): identity comes from a server-side PHP session (never set here
since nobody logs in), so a forged userid cookie is ignored and every visitor
gets the public view. Footer reports 0.78.
Env:
  OPENFORUM_DIR    serve the forum under a sub-directory (e.g. /OpenForum)
  OPENFORUM_LINKS  "0" = index lists no member link (the check falls back to
                   "admin"); "ghost" = the only link names a deleted account
  OPENFORUM_ADMIN  administrator account name (default "admin"); with LINKS=0
                   and another name, only the version fallback can fire
"""
import html
import os
import secrets
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("OPENFORUM_MODE", "patched") == "vuln"
BASE = os.environ.get("OPENFORUM_DIR", "").rstrip("/")
LINKS = os.environ.get("OPENFORUM_LINKS", "1")
LINK_USERS = {"0": (), "ghost": ("ghost",)}.get(LINKS, ("alice",))
ADMIN = os.environ.get("OPENFORUM_ADMIN", "admin")
VERSION = "0.66" if VULN else "0.78"
USERS = {
    ADMIN: {"group": "administrator", "email": "root@forum.example", "signature": "The admin"},
    "alice": {"group": "registered", "email": "alice@forum.example", "signature": "Hi there"},
}


def page(title, body):
    return (
        "<html><head><title>openForum - %s</title></head><body>"
        "<table width=\"100%%\"><tr><td><a href=\"index.php\">openForum</a></td></tr></table>"
        "%s"
        "<p align=\"center\">Powered by <a title=\"OpenForum@SourceForge\" "
        "href=\"http://openforum.sourceforge.net/\">OpenForum</a> Version %s Beta Release: "
        "not for deployment in production environment</p>"
        "</body></html>" % (title, body, VERSION)
    )


def edit_form(user):
    d = USERS[user]
    return (
        "<form enctype=\"multipart/form-data\" action=\"profile.php\" method=post>"
        "<table class=\"main\" width=\"100%%\">"
        "<input type=hidden name=\"update\" value=\"1\">"
        "<input type=hidden name=\"user\" value=\"%s\">"
        "<tr><td class=\"main\"><span class=form>E-mail:</span><br>"
        "<input type=text name=\"email\" value=\"%s\" size=40 readonly=true><br></td></tr>"
        "<tr><td class=\"main\"><span class=form>Signature<br>"
        "<textarea rows=4 cols=50 name=\"signature\">%s</textarea><br></td></tr>"
        "<tr><td class=\"main\">Password: <input type=password name=\"password\"></td></tr>"
        "<tr><td class=\"main\"><input type=submit name=\"submit\" value=\"Update!\"></td></tr>"
        "</table></form>" % (user, d["email"], d["signature"])
    )


def public_view(user):
    d = USERS[user]
    return (
        "<table class=\"main\" width=\"100%%\">"
        "<tr><td class=\"main\" width=\"40%%\">Group</td><td class=\"main\" width=\"60%%\">%s</td></tr>"
        "<tr><td class=\"main\" width=\"40%%\">E-mail</td><td class=\"main\" width=\"60%%\">%s</td></tr>"
        "</table>" % (d["group"], d["email"])
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookies=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookies(self):
        out = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def _identity(self):
        # 0.66: trusts the client-side cookie; 0.72+: server-side session only
        return self._cookies().get("userid") if VULN else None

    def _route(self, params):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if BASE:
            if not path.startswith(BASE + "/"):
                return self._send(404, "<h1>Not Found</h1>")
            path = path[len(BASE):]
        q = dict(urllib.parse.parse_qsl(parsed.query))
        q.update(params)
        if path in ("/", "/index.php"):
            links = "".join(
                "<a href=\"profile.php?user=%s\">%s</a> " % (u, u) for u in LINK_USERS
            )
            body = page("Forums", "<table><tr><td>General</td><td>last post by %s</td></tr></table>" % links)
            sid = secrets.token_hex(8)
            cookie = ("sessid=%s; path=/" % sid) if VULN else ("PHPSESSID=%s; path=/" % sid)
            return self._send(200, body, [cookie])
        if path == "/profile.php":
            ident = self._identity()
            user = q.get("user") or ident or ""
            if user not in USERS:
                return self._send(200, page("Profile", "Userid unknown"))
            if self.command == "POST" and q.get("update") == "1":
                if ident == user:
                    return self._send(200, page("Profile", "<br>updated<br><table width=\"100%\"></table>"))
                return self._send(200, page("Profile", "User not allowed"))
            if ident == user:
                return self._send(200, page("Profile", "&gt; Profile: %s" % html.escape(user) + edit_form(user)))
            return self._send(200, page("Profile", "&gt; Profile: %s" % html.escape(user) + public_view(user)))
        return self._send(404, "<h1>Not Found</h1>")

    def do_GET(self):
        self._route({})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode("latin1") if n else ""
        params = {}
        if "application/x-www-form-urlencoded" in self.headers.get("Content-Type", ""):
            params = dict(urllib.parse.parse_qsl(data))
        self._route(params)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
