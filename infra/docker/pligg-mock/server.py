#!/usr/bin/env python3
"""Pligg CMS mock — storyrss.php / story.php title SQLi (CVE-2010-2577) and
groupadmin.php role SQLi (CVE-2010-3013).

Reproduces Pligg 1.1.0 (vuln) / 1.1.1 (patched) behaviour, from the release zips:
  * storyrss.php / story.php?title=<t>: SELECT link_id ... WHERE link_title_url = '<t>'.
    A found, non-spam link shows the story (RSS document / story page); anything
    else redirects to /404error.php. The only story is the install's "About" page
    (title_url "about").
  * groupadmin.php: no login. check_referrer() answers "Wrong security code" to a
    request with parameters from a client with no PHP session; a GET without
    parameters starts one (Set-Cookie PHPSESSID). With role, id and userid numeric:
    UPDATE ... set member_role='<role>' ... then 302 to /group_story.php?id=<id>.
The site may also live under /pligg.
  * login.php (1.0.2 / 1.0.3, CVE-2009-4788): shows the login form (hidden processlogin and
    return inputs); ?op=logout&return=<url> clears the cookie and redirects to <url>. 1.0.3
    replaces a return that does not start with the site base by the base.

PLIGG_MODE:
  vuln          — the injected SQL is "evaluated": the a*b=<c> boolean returns the
                  About story when c is the product, SLEEP(n) sleeps n seconds.
  vuln_nostory  — vulnerable, but no readable story (only spam): the boolean never
                  shows a story, SLEEP still works (time-based fallback).
  patched       — 1.1.1: values escaped, payloads are plain strings.
  redirect_vuln — 1.0.2 login.php: logout redirects to any return URL.
  redirect_patched — 1.0.3 login.php: a foreign return URL becomes the site base.
  redirect_noform  — not Pligg: any page redirects to the return parameter, no login form.
  xss_vuln      — 1.0.2 check_referrer(): vote.php with a parameter and a foreign Referer
                  answers "Wrong Referrer '<Referer>'" with the header echoed raw (CVE-2009-4786).
  xss_patched   — 1.0.3: the Referer goes through strip_tags first, so tags vanish.
  xss_escaped   — vulnerable text, but the header is HTML-encoded.
  xss_noform    — not Pligg: echoes the Referer raw on any page, no login form.
  tarpit        — not vulnerable; any request whose value contains "SLEEP(" is held
                  for the same 9 s (constant-delay WAF) — must stay clean.
"""
import os
import re
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PLIGG_MODE", "patched")
VULN = MODE in ("vuln", "vuln_nostory")
HAS_STORY = MODE != "vuln_nostory"
SESSIONS = set()

BOOL_RE = re.compile(
    r"^.*' OR (\d+)\*(\d+)=(\d+) ORDER BY link_status=0x7370616d,link_id LIMIT 1-- -$"
)
UNION_SLEEP_RE = re.compile(r"^.*' UNION SELECT SLEEP\((\d+)\)-- -$")
WHERE_SLEEP_RE = re.compile(
    r"^.*' WHERE 0 OR \(SELECT \* FROM \(SELECT\(SLEEP\((\d+)\)\)\)\w+\)=-1-- -$"
)

RSS = (
    '<?xml version="1.0" encoding="utf-8"?>\n<rss version="2.0" \n'
    'xmlns:content="http://purl.org/rss/1.0/modules/content/"\n'
    'xmlns:wfw="http://wellformedweb.org/CommentAPI/"\n'
    'xmlns:dc="http://purl.org/dc/elements/1.1/"\n>\n<channel>\n'
    "<title>Pligg - About</title>\n<link>http://pligg.example/story.php?id=1</link>\n"
    "<description>About Pligg</description>\n<language>english</language>\n"
    "</channel>\n</rss>\n"
)
STORY = (
    "<!DOCTYPE html><html><head><title>About | Pligg</title></head>"
    "<body><div id=\"content\"><h2>About Pligg</h2></div></body></html>"
)


LOGIN = (
    "<!DOCTYPE html><html><head><title>Login | Pligg</title></head><body>"
    '<form action="/login.php" method="post">'
    '<input type="hidden" name="processlogin" value="1"/>'
    '<input type="hidden" name="return" value=""/>'
    '<input type="text" name="username"/><input type="password" name="password"/>'
    "</form></body></html>"
)


def tarpit(value):
    if MODE == "tarpit" and "SLEEP(" in value.upper():
        time.sleep(9)


def lookup_title(title):
    """link_id the title query returns (None = no row)."""
    tarpit(title)
    if not VULN:
        return 1 if (title == "about" and HAS_STORY) else None
    m = BOOL_RE.match(title)
    if m:
        a, b, c = (int(x) for x in m.groups())
        return 1 if (a * b == c and HAS_STORY) else None
    m = UNION_SLEEP_RE.match(title)
    if m:
        time.sleep(min(int(m.group(1)), 30))
        return 0  # SLEEP() returns 0 — no link 0
    if "'" in title:
        return None  # SQL error: get_var returns nothing
    return 1 if (title == "about" and HAS_STORY) else None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html; charset=UTF-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, loc, extra=None):
        h = {"Location": loc}
        h.update(extra or {})
        self._send(302, "", headers=h)

    def _session(self):
        """(cookie header to set or None, client already had a session)."""
        jar = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                jar[k] = v
        sid = jar.get("PHPSESSID")
        if sid in SESSIONS:
            return None, True
        sid = secrets.token_hex(13)
        SESSIONS.add(sid)
        return {"Set-Cookie": "PHPSESSID=%s; path=/" % sid}, False

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path.startswith("/pligg/"):
            path = path[len("/pligg"):]
        qs = parse_qs(url.query, keep_blank_values=True)
        get = {k: v[0] for k, v in qs.items()}

        if path in ("/storyrss.php", "/story.php"):
            set_cookie, _ = self._session()
            title = get.get("title", "")
            link = lookup_title(title) if title else None
            if link == 1:
                if path == "/storyrss.php":
                    return self._send(200, RSS, "text/html; charset=UTF-8", set_cookie)
                return self._send(200, STORY, headers=set_cookie)
            return self._redirect("/404error.php", set_cookie)

        if path == "/groupadmin.php":
            set_cookie, had = self._session()
            if get:
                referer = self.headers.get("Referer")
                if referer:
                    if "pligg.example" not in referer:
                        return self._send(200, "Wrong Referrer '%s'" % referer, headers=set_cookie)
                elif not had:
                    return self._send(200, "Wrong security code", headers=set_cookie)
            if "role" in get:
                gid, uid, role = get.get("id", ""), get.get("userid", ""), get["role"]
                if not (gid.isdigit() and uid.isdigit()):
                    return self._send(200, "", headers=set_cookie)
                tarpit(role)
                if VULN:
                    m = WHERE_SLEEP_RE.match(role)
                    if m:
                        time.sleep(min(int(m.group(1)), 30))
                return self._redirect("/group_story.php?id=%s" % gid, set_cookie)
            return self._send(200, "", headers=set_cookie)

        if MODE.startswith("xss_"):
            ref = self.headers.get("Referer")
            if MODE == "xss_noform":
                return self._send(200, "Wrong Referrer '%s'" % (ref or ""))
            if path == "/login.php":
                return self._send(200, LOGIN)
            if path == "/vote.php" and get and ref and "pligg.example" not in ref:
                if MODE == "xss_patched":
                    ref = re.sub(r"<[^>]*>?", "", ref)
                elif MODE == "xss_escaped":
                    ref = ref.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                return self._send(200, "Wrong Referrer '%s'" % ref)
            return self._send(404, "Not found", "text/plain")

        if path == "/login.php" and MODE.startswith("redirect_"):
            base = "/pligg/" if self.path.startswith("/pligg/") else "/"
            ret = get.get("return", "")
            if MODE == "redirect_noform":
                return self._redirect(ret) if ret else self._send(404, "Not found", "text/plain")
            if get.get("op") == "logout":
                if MODE == "redirect_patched" and not ret.startswith(base):
                    ret = base
                return self._redirect(ret or "./", {"Set-Cookie": "PHPSESSID=; path=/"})
            return self._send(200, LOGIN)
        if path in ("/", "/index.php"):
            return self._send(200, "<html><head><title>Pligg</title>"
                                   '<meta name="generator" content="Pligg"/></head>'
                                   "<body>Pligg CMS</body></html>")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
