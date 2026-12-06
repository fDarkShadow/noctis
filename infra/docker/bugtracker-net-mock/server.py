#!/usr/bin/env python3
"""BugTracker.NET mock — about.html version, query-string logon, search.aspx.

BTNET_MODE=vuln    3.4.3: search.aspx copies a text custom field straight into
                   "[col] like '%<value>%'" (CVE-2010-3188).
BTNET_MODE=patched 3.4.4: same page, single quotes doubled first.
BTNET_DIR          install directory ("" = web root, e.g. "/btnet").
BTNET_VERSION      override the about.html version line ("" = no version;
                   patched + "3.4.3 …" = search.aspx fixed by hand).

The search query really runs on an in-memory SQLite copy of the bugs table,
with the WHERE clause wrapped the way Util.alter_sql_per_project_permissions
does for a non-admin user: "where ( <clauses> ) AND ( <perm> ) order by …".
"""
import os
import re
import sqlite3
import uuid
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("BTNET_MODE", "patched") == "vuln"
BASE = os.environ.get("BTNET_DIR", "").rstrip("/")
VERSION = os.environ.get(
    "BTNET_VERSION", "3.4.3   2010/08/18" if VULN_MODE else "3.4.4   2010/08/21")
USERS = {"admin": "admin", "developer": "admin"}
SESSIONS = {}
VIEWSTATE = "/wEPDwUKMTY1NDU2MTA1MmRkVm9jdGlzQnRuZXRNb2NrVmlld1N0YXRl"
EVENTVAL = "/wEWBQKcvuSoBgKM54rGBgK7q7GGCALWlM+bAgLN0/+vDQ=="

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
create table bugs (bg_id integer primary key, bg_short_desc text,
                   bg_project int, mynum int, [my cust] varchar(60));
insert into bugs values (1, 'Login page shows a blank screen', 1, 3, 'alpha');
insert into bugs values (2, 'Export to Excel drops the last row', 1, 5, 'beta');
""")

ABOUT = """<!--
Copyright 2002-2010 Corey Trager
Distributed under the terms of the GNU General Public License
-->

<head>
<title id="titl">BugTracker.NET - about</title>
<link rel="StyleSheet" href="btnet.css" type="text/css">
</head>
<body style="margin-left:100px;">

<p>&nbsp;<p>

<a style="font-size:12pt; font-weight: bold;" href=http://ifdefined.com/bugtrackernet.html>BugTracker.NET</a>

<p>

{version}

<p>
"""

LOGON = """<html>
<head>
<title id="titl">btnet logon</title>
<link rel="StyleSheet" href="btnet.css" type="text/css">
</head>
<body onload="document.forms[0].user.focus()">
<div style="float: right;">
<span>
	<a target=_blank style=" font-size: 7pt; font-family: arial; letter-spacing: 1px;" href=http://ifdefined.com/bugtrackernet.html>BugTracker.NET</a>
	<br>
	<a target=_blank style=" font-size: 7pt; font-family: arial; letter-spacing: 1px;" href=about.html>About</a>
</span>
</div>
<form name="ctl00" method="post" action="default.aspx" id="ctl00" class="frm">
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="/wEPDwULLTEwODQ0MTk2OTBkZA==" />
<span id="msg" class="err">{msg}</span>
<td><input name="user" type="text" id="user" class="txt" /></td>
<td><input name="pw" type="password" id="pw" class="txt" /></td>
<input class=btn type=submit value="Logon" name="ctl01">
</form></body></html>
"""

SEARCH_HEAD = """<html>
<head>
<title id="titl">BugTracker.NET - search</title>
</head>
<body>
<form name="ctl00" method="post" action="search.aspx" id="ctl00" class="frm" onmouseover="hide_suggest()">
<div>
<input type="hidden" name="__VIEWSTATE" id="__VIEWSTATE" value="{vs}" />
</div>
<table border=0 cellpadding=6 cellspacing=0>
<tr><td><span class=lbl id="mynum_label">mynum:&nbsp;</span><td colspan=3><input type=text class=txt  onkeyup="on_change()"  size=30 maxlength=30 name="mynum" id="mynum" value="">&nbsp;&nbsp;<span class=smallnote>Enter multiple values using commas, no spaces: 1,2,3</span>
<tr><td><span class=lbl id="due_label">due:&nbsp;</span><td colspan=3>from:&nbsp;&nbsp;<input type=text class='txt date'  onkeyup="on_change()"  size=10 maxlength=10 name="due" id="due" value=""><a style='font-size: 8pt;'  href="javascript:show_calendar('due')">&nbsp;[select]</a>
<tr><td><span class=lbl id="mycust_label">my cust contains:&nbsp;</span><td colspan=3><input type=text class=txt  onkeyup="on_change()"  size=60 maxlength=60 name="my cust" id="mycust" value="">
	<tr>
			<input name="project_changed" type="hidden" id="project_changed" value="0" />
			<input name="hit_submit_button" type="hidden" id="hit_submit_button" value="0" />
			<input name="hit_save_query_button" type="hidden" id="hit_save_query_button" value="0" />
			<input name="ctl08" type="submit" class="btn" onclick="set_hit_submit_button()" value="&nbsp;&nbsp;&nbsp;Search&nbsp;&nbsp;&nbsp;" />
</table>
<div>
	<input type="hidden" name="__EVENTVALIDATION" id="__EVENTVALIDATION" value="{ev}" />
</div></form>
"""

ERROR_PAGE = """<html><head><title>Runtime Error</title></head><body>
<h1>Server Error in '{base}' Application.<hr width=100% size=1 color=silver></h1>
<h2> <i>Runtime Error</i> </h2></body></html>"""


def in_not_in(v):
    return "(" + ",".join("N'" + p.replace("'", "''") + "'"
                          for p in v.split(",")) + ")"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", "Microsoft-IIS/6.0")
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("X-AspNet-Version", "2.0.50727")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        u = urlsplit(self.path)
        p = u.path
        if BASE:
            if not p.lower().startswith(BASE.lower() + "/"):
                return None, parse_qs(u.query)
            p = p[len(BASE):]
        return p.lower(), parse_qs(u.query, keep_blank_values=True)

    def _user(self):
        m = re.search(r"(?:^|;\s*)se_id=([0-9a-f-]{36})", self.headers.get("Cookie", ""))
        return SESSIONS.get(m.group(1)) if m else None

    def do_GET(self):
        p, q = self._route()
        if p == "/about.html":
            ver = ("Version " + VERSION) if VERSION else ""
            return self._send(200, ABOUT.format(version=ver))
        if p in ("/", "/default.aspx"):
            user = q.get("user", [None])[0]
            pw = q.get("password", [None])[0]
            if user is None or pw is None:
                return self._send(200, LOGON.format(msg=""))
            if USERS.get(user) != pw:
                return self._send(200, LOGON.format(msg="Invalid User or Password."))
            guid = str(uuid.uuid4())
            SESSIONS[guid] = user
            path = (BASE or "") + "/"
            return self._send(302, "<html><body>Object moved</body></html>", extra=[
                ("Location", path + "bugs.aspx"),
                ("Set-Cookie", "ASP.NET_SessionId=" + uuid.uuid4().hex[:24] + "; path=/; HttpOnly"),
                ("Set-Cookie", "se_id=" + guid + "; path=" + path),
                ("Set-Cookie", "user=name=" + user + "&NTLM=0; expires=Mon, 01-Jan-2035 00:00:00 GMT; path=" + path),
            ])
        if p == "/search.aspx":
            if not self._user():
                return self._send(302, "Object moved", extra=[
                    ("Location", (BASE or "") + "/default.aspx?url=search.aspx")])
            return self._search({})
        self._send(404, "<html><body><h2>The resource cannot be found.</h2></body></html>")

    def do_POST(self):
        p, q = self._route()
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"), keep_blank_values=True)
        if p == "/search.aspx":
            if not self._user():
                return self._send(302, "Object moved", extra=[
                    ("Location", (BASE or "") + "/default.aspx?url=search.aspx")])
            if form.get("__VIEWSTATE", [""])[0] != VIEWSTATE or \
               form.get("__EVENTVALIDATION", [""])[0] != EVENTVAL:
                return self._send(500, ERROR_PAGE.format(base=BASE or "/"))
            return self._search(form)
        if p in ("/", "/default.aspx"):
            return self._send(200, LOGON.format(msg="Invalid User or Password."))
        self._send(404, "<html><body><h2>The resource cannot be found.</h2></body></html>")

    def _search(self, form):
        clauses = []
        if form.get("hit_submit_button", ["0"])[0] == "1":
            num = form.get("mynum", [""])[0]
            if num != "":
                clauses.append(" [mynum] in " + in_not_in(num) + "\n")
            cust = form.get("my cust", [None])[0]
            if cust:
                if not VULN_MODE:
                    cust = cust.replace("'", "''")   # the 3.4.4 fix
                clauses.append(" [my cust] like '%" + cust + "%'\n")
        # build_where joins with "and" only when the and_or radio says so
        joiner = " and " if form.get("and_or", [""])[0] == "and" else " or "
        where = (" where " + joiner.join(clauses)) if clauses else ""
        sql = "select bg_id, bg_short_desc from bugs" + where + " order by bg_id desc"
        # Util.alter_sql_per_project_permissions (non-admin user)
        wpos = sql.upper().find("WHERE")
        opos = sql.upper().rfind("ORDER BY")
        if wpos != -1 and opos > wpos:
            sql = (sql[:wpos + 5] + " /* altered - both  */ ( " + sql[wpos + 5:opos]
                   + " ) AND ( bugs.bg_project in (1) ) " + sql[opos:])
        try:
            rows = DB.execute(sql).fetchall()
        except sqlite3.Error:
            return self._send(500, ERROR_PAGE.format(base=BASE or "/"))
        out = SEARCH_HEAD.format(vs=VIEWSTATE, ev=EVENTVAL)
        if rows:
            out += "<a target=_blank href=print_bugs.aspx>print list</a><br><table class=bugt>"
            for bid, desc in rows:
                out += ("<tr><td class=bugd>%d<td class=bugd><a onmouseover=on_mouse_over(this) "
                        "onmouseout=on_mouse_out() href=edit_bug.aspx?id=%d>%s</a>"
                        % (bid, bid, escape(desc)))
            out += "</table>"
        else:
            out += "<p>No bugs<p>"
        self._send(200, out + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
