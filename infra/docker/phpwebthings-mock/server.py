#!/usr/bin/env python3
"""Mock for phpWebThings 1.4.x forum.php SQL injection — CVE-2005-3585 (forum), CVE-2005-4218 (msg).

Vuln (phpwebthings-1.4.zip, no authentication):
  forum.php?forum=X            → draw_fs_form() (modules/forum/functions.php):
        $stmt = "select * from {$config["prefix"]}_forums where cod=$forumcod";
        if( !($ret = db_query($stmt)) ) { print $lang["ERROR_04"].": ".db_error(); return; }
        theme_draw_centerbox_open( $lang["FORUM_SEARCH_TITLE"]." - ".$forum["title"] );
        ... <input type="hidden" value="$forumcod" name="sforum">
     _forums: cod, title, descr, locked, notifies, register (6 columns, title 2nd).
  forum.php?act=split&msg=X&forum=Y → modules/forum/split.php (no moderator check):
        SELECT * FROM {prefix}_forum_msgs WHERE cod = $msg AND forum = $forum
        <input type="text" name="subname" value="<?php echo $onderwerp;?>" >   (failed query → empty)
     _forum_msgs: 14 columns, title 6th.
A tiny evaluator emulates MySQL for "<int> UNION [ALL] SELECT ..." (0x hex literals, integers,
a*b, CONCAT(), null); "-- ", "#" and "/*" comments end the statement.

PHPWT_MODE:
  vuln     — the code above (1.4.x).
  patched  — 1.5.0: forum/msg cast with intval(), act=split needs a moderator (anonymous →
             empty page body, no form).
  reflect  — (TN) a fixed install whose template echoes the raw forum / msg values verbatim
             into the page (search title, hidden input, split field) without running them.
core/editor.php?editor_insert_bottom=X — CVE-2006-6042 (<= 1.5.2, register_globals): include($editor_insert_bottom).
  vuln: /proc/version (or /windows/win.ini when PHPWT_OS=win; PHPWT_OS=none = open_basedir, warning only) prints the file; any other path gives the PHP
        "failed to open stream" warning; patched: the variable is ignored; reflect: echoes the raw value;
        blanket: (TN) prints the kernel line for every value (honeypot / catch-all).
help.php?module=X — CVE-2009-2081 (<= 1.5.2): include("modules/".$module."/help.php") style LFI, the NUL byte cuts the suffix.
  vuln: "../" is resolved from /var/www/phpwebthings/modules and the file read (/etc/passwd; /windows/win.ini when
        PHPWT_OS=win); a path that does not exist gives the PHP "failed to open stream" warning;
        patched: PHP >= 5.3.4, the NUL byte is rejected, nothing is read; blanket: (TN) prints passwd for every value.
PHPWT_DIR (default /phpwebthings) is where forum.php is served ("/" = web root).
"""
import html
import os
import posixpath
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPWT_MODE", "patched")
BASE = os.environ.get("PHPWT_DIR", "/phpwebthings").rstrip("/")
SCRIPT = BASE + "/forum.php"
EDITOR = BASE + "/core/editor.php"
HELP = BASE + "/help.php"
WINDOWS = os.environ.get("PHPWT_OS", "") == "win"
UNREADABLE = os.environ.get("PHPWT_OS", "") == "none"  # open_basedir: include() warns for every path
KERNEL = "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
VERSION = "1.5.0" if MODE != "vuln" else "1.4"

FORUMS = {1: "General discussion", 2: "Announcements"}
MSGS = {1: "Welcome to the forum"}


class SqlError(Exception):
    pass


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x.strip() for x in out]


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"(?i)concat\((.*)\)", e, re.S)
    if m:
        return "".join(ev(x) for x in split_top(m.group(1)))
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    if e.lower() == "null":
        return ""
    raise SqlError("You have an error in your SQL syntax")


def run_where(table, ncols, title_idx, tail):
    """WHERE cod=<tail> on a table: returns the title of the first row, None if no row."""
    sql = re.split(r"--\s|#|/\*", tail, maxsplit=1)[0]
    if "'" in sql or '"' in sql:
        raise SqlError("You have an error in your SQL syntax")
    m = re.fullmatch(r"\s*(-?\d+)(\s+and\s+forum\s*=\s*-?\d+)?\s*", sql, re.I)
    if m:
        return table.get(int(m.group(1)))
    m = re.fullmatch(r"(?is)\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.+?)\s*", sql)
    if m:
        cols = split_top(m.group(2))
        if len(cols) != ncols:
            raise SqlError("The used SELECT statements have a different number of columns")
        row = table.get(int(m.group(1)))
        if row is not None:
            return row
        return ev(cols[title_idx])
    raise SqlError("You have an error in your SQL syntax")


def php_int(v):
    m = re.match(r"\s*[+-]?\d+", v)
    return int(m.group(0)) if m else 0


def page(inner):
    return ("<html><head><title>phpWebThings - Forum</title></head><body>\n"
            "<table class=\"centerbox\"><tr><td>\n" + inner + "\n</td></tr></table>\n"
            "&nbsp;This website was created with <a href=\"http://www.phpwebthings.org\" "
            "target=\"_blank\">phpWebThings</a> " + VERSION + ".\n</body></html>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def search_box(self, forum):
        if MODE == "vuln":
            try:
                title = run_where(FORUMS, 6, 1, forum) or ""
            except SqlError as e:
                return "Database error: " + str(e)
            shown = forum
        elif MODE == "reflect":
            title, shown = forum, forum
        else:
            cod = php_int(forum)
            title, shown = FORUMS.get(cod, ""), str(cod)
        return ("<div class=\"centerboxtitle\">Forum search - " + title + "</div>\n"
                "<form method=\"post\" action=\"forum.php\"><input type=\"hidden\" value=\""
                + shown + "\" name=\"sforum\">\n<input name=\"forum_searchterms\" size=\"60\">"
                "</form>")

    def split_form(self, msg, forum):
        if MODE == "patched":
            return ""  # 1.5.0: non-moderator → the case breaks without output
        if MODE == "vuln":
            try:
                title = run_where(MSGS, 14, 5, msg + " AND forum = " + forum) or ""
            except SqlError:
                title = ""
        else:
            title = msg
        return ("<div class=\"centerboxtitle\">Split topic</div>\n"
                "<form action=\"forum.php?act=split2&msgi=&msg=" + msg + "&forum=" + forum
                + "\" method=\"post\"><b>New subject: </b><input type=\"text\" name=\"subname\""
                " value=\"" + title + "\" ></form>")

    def editor(self, val):
        if val is None or MODE == "patched":
            return "<form name=\"editor\"><textarea name=\"text\"></textarea></form>"
        if MODE == "reflect":
            return "<div>editor_insert_bottom = " + html.escape(val) + "</div>"
        if MODE == "blanket":
            return "<pre>" + KERNEL + "</pre>"
        real = "/windows/win.ini" if WINDOWS else "/proc/version"
        if val == real and not UNREADABLE:
            return "<pre>" + (WININI if WINDOWS else KERNEL) + "</pre>"
        return ("<br />\n<b>Warning</b>:  main(" + val + "): failed to open stream: No such file or "
                "directory in <b>/var/www/phpwebthings/core/editor.php</b> on line <b>57</b><br />")

    def helpphp(self, val):
        if val is None or MODE == "patched":
            return "<h1>Help</h1><p>Select a module.</p>"
        files = {"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"}
        if WINDOWS:
            files = {"/windows/win.ini": WININI}
        if MODE == "blanket":
            return "<pre>" + next(iter(files.values())) + "</pre>"
        cut = val.split("\0", 1)[0]
        real = posixpath.normpath("/var/www/phpwebthings/modules/" + cut)
        if real in files:
            return "<pre>" + files[real] + "</pre>"
        return ("<br />\n<b>Warning</b>:  include(" + cut + "): failed to open stream: No such file or "
                "directory in <b>/var/www/phpwebthings/help.php</b> on line <b>12</b><br />")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == HELP:
            params = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
            self._send(200, page(self.helpphp(params.get("module"))))
            return
        if path == EDITOR:
            params = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
            self._send(200, page(self.editor(params.get("editor_insert_bottom"))))
            return
        if path != SCRIPT:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")
            return
        params = {}
        for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True):
            params.setdefault(k, v)
        act = params.get("act")
        if act == "split":
            self._send(200, page(self.split_form(params.get("msg", ""), params.get("forum", ""))))
        elif "forum" in params and "msg" not in params:
            self._send(200, page(self.search_box(params["forum"])
                                 + "\n<p>No topics in this forum.</p>"))
        else:
            rows = "".join("<li><a href=\"forum.php?forum=%d\">%s</a></li>" % (k, html.escape(v))
                           for k, v in FORUMS.items())
            self._send(200, page("<ul>" + rows + "</ul>"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
