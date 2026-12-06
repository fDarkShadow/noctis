#!/usr/bin/env python3
"""WebTitan web filter appliance mock — categories-x.php sortkey SQL injection
(CVE-2014-4307) and logs-x.php logfile path traversal (CVE-2014-4306).

WebTitan before 4.04 (SEC Consult SA-20140606-0, tested on 4.01 build 68):
  - categories-x.php?getcategories&sortkey=<x> puts sortkey into the ORDER BY
    of the category list query unescaped (PoC: sortkey=name) limit 1;--). The
    script needs no session when the User-Agent is "Shockwave Flash" (the
    Flash UI's own requests).
  - POST logs-x.php jaction=download&logfile=<x> sends the file at the log
    directory + logfile, without a session, so ../ reads any file.
Version 4.04 fixed both: sortkey is checked against the known columns, and the
log name is reduced to a file name of the log directory.

The vulnerable branch runs the category query for real on SQLite (string
concatenation, like the appliance); the patched branch whitelists sortkey.
Canned files only — the host file system is never read.

Modes (WEBTITAN_MODE):
  vuln     both flaws.
  patched  WebTitan >= 4.04.
  blanket  honeypot: categories-x.php always answers the full list and
           logs-x.php returns the fake passwd for ANY logfile containing
           "passwd", even an absent one (control FP trap).
"""
import json
import os
import posixpath
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("WEBTITAN_MODE", "patched")

FAKE_PASSWD = (
    "# $FreeBSD: release/9.1.0/etc/master.passwd 218047 2011-01-28 22:29:38Z pjd $\n"
    "#\n"
    "root:*:0:0:Charlie &:/root:/bin/csh\n"
    "toor:*:0:0:Bourne-again Superuser:/root:\n"
    "daemon:*:1:1:Owner of many system processes:/root:/usr/sbin/nologin\n"
    "www:*:80:80:World Wide Web Owner:/nonexistent:/usr/sbin/nologin\n"
)
LOG_DIR = "/usr/blocker/logs"
FAKE_FILES = {
    "/etc/passwd": FAKE_PASSWD,
    LOG_DIR + "/webtitan.log": "Jun  6 10:00:01 webtitan blocker: started\n",
}

CATEGORY_NAMES = [
    "Abortion", "Adult", "Advertising", "Alcohol and Tobacco", "Arts", "Auctions",
    "Blogs", "Botnets", "Business", "Chat", "Computers and Technology", "Criminal Skills",
    "Dating", "Downloads", "Drugs", "Education", "Entertainment", "Fashion", "Finance",
    "Gambling", "Games", "Government", "Hacking", "Hate Speech", "Health", "Hobbies",
    "Hosting", "Humor", "Job Search", "Kids", "Malware", "Military", "Music", "News",
    "Nudity", "Peer to Peer", "Phishing", "Politics", "Pornography", "Proxy Avoidance",
    "Real Estate", "Religion", "Search Engines", "Shopping", "Social Networking",
    "Sports", "Spyware", "Streaming Media", "Travel", "Vehicles", "Violence",
    "Weapons", "Web-based Email",
]

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE categories (categoryid INTEGER, name TEXT, type TEXT)")
DB.executemany("INSERT INTO categories VALUES (?, ?, 'SYSTEM')",
               [(i + 1, n) for i, n in enumerate(CATEGORY_NAMES)])
DB_LOCK = threading.Lock()
SORT_COLUMNS = {"name", "categoryid", "type"}

LOGIN_PAGE = """<!DOCTYPE html>
<html><head><title>WebTitan</title></head>
<body><div id="header"><h1>WebTitan</h1></div>
<form action="login-x.php" method="post"><input type="text" name="username"/>
<input type="password" name="password"/><input type="submit" value="Login"/></form>
<div id="footer">&copy; 2014 Copperfasten Technologies. All rights reserved.</div>
</body></html>
"""


def category_query(sortkey):
    sql = "SELECT categoryid, name, type FROM categories ORDER BY lower(" + sortkey + ")"
    with DB_LOCK:
        return DB.execute(sql).fetchall()


def categories(sortkey):
    if MODE == "vuln":
        try:
            rows = category_query(sortkey)
        except sqlite3.Error:
            return json.dumps({"success": False, "totalRecords": 0, "records": []})
    else:
        rows = category_query(sortkey if sortkey in SORT_COLUMNS else "name")
    recs = [{"categoryid": str(r[0]), "name": r[1], "type": r[2]} for r in rows]
    return json.dumps({"totalRecords": len(CATEGORY_NAMES), "records": recs})


def log_download(logfile):
    if MODE == "blanket":
        return FAKE_PASSWD if "passwd" in logfile else None
    if MODE == "vuln":
        path = posixpath.normpath(LOG_DIR + "/" + logfile)
    else:
        path = LOG_DIR + "/" + posixpath.basename(logfile)
    return FAKE_FILES.get(path)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Apache/2.2.25 (FreeBSD)")
        self.send_header("X-Powered-By", "PHP/5.4.17")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _params(self, parts):
        q = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("latin-1") if n else ""
            q.update({k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()})
        return q

    def _login_redirect(self):
        self._send(302, "", extra=[("Location", "login.php")])

    def _handle(self):
        parts = urlsplit(self.path)
        q = self._params(parts)
        if parts.path in ("/", "/login.php"):
            self._send(200, LOGIN_PAGE)
            return
        if parts.path == "/categories-x.php":
            if self.headers.get("User-Agent", "") != "Shockwave Flash":
                self._login_redirect()
                return
            if "getcategories" not in q:
                self._send(200, json.dumps({"success": False}), ct="application/json")
                return
            if MODE == "blanket":
                body = categories("name")
            else:
                body = categories(q.get("sortkey", "name"))
            self._send(200, body, ct="application/json")
            return
        if parts.path == "/logs-x.php":
            if q.get("jaction") != "download":
                self._login_redirect()
                return
            content = log_download(q.get("logfile", ""))
            if content is None:
                self._send(200, "")
                return
            name = posixpath.basename(q.get("logfile", ""))
            self._send(200, content, ct="application/octet-stream",
                       extra=[("Content-Disposition", 'attachment; filename="%s"' % name)])
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
