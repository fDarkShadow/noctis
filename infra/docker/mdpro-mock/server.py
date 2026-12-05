#!/usr/bin/env python3
"""Mock for CVE-2009-2618 — MDPro (MAXdev) polls/Surveys module pollID SQL injection.

index.php answers 200 with the portal page and the generator tag that MDPro's
includes/xhtml.php prints:
    1.083 (MAXdev-branded package): <meta name="generator" content="MAXdev 1.083 - http://www.maxdev.it" />
    1.0821 and older:                <meta name="generator" content="MDPro 1.0821 - ..." />

modules.php?op=modload&name=<polls module>&file=index&req=results&pollID=<id>
runs, as includes/blocks/poll.php pollResults() does,
    SELECT pn_title, pn_voting FROM md_poll_desc WHERE pn_pollid=<id>
with <id> unquoted (pnVarPrepForStore() = addslashes only) and prints the poll
title as <br><span class="pn-normal"><b>TITLE</b></span><br><br>. The next query
(pollResultsChart) wraps <id> in parentheses, so a UNION payload makes it fail and
PHP dies with a fatal error after the title has been printed.
A tiny expression evaluator emulates MySQL for the UNION SELECT row (0x hex
literals, integers, a*b, CONCAT()); "-- " / "#" comment the rest out. A column
count other than 2 gives no row (ADOdb returns false, PHP fatal).
pnAPI.php's GET filter (" and ... =", " or ... like", a double quote) answers a
redirect to index.php, as MDPro does.

MDPRO_MODE   vuln | patched (pollID cast with intval()) | reflect (raw pollID
             echoed in the page, unevaluated — TN for a reflecting page)
MDPRO_BRAND  MAXdev (default) | MDPro — generator tag product token
MDPRO_VERSION  default 1.083
MDPRO_POLLS  polls module directory name (default NS-Polls); "none" = not installed
MDPRO_DIR    serve the portal under a sub-directory (e.g. /mdpro)
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MDPRO_MODE", "patched")
VULN_MODE = MODE == "vuln"
BRAND = os.environ.get("MDPRO_BRAND", "MAXdev")
VERSION = os.environ.get("MDPRO_VERSION", "1.083")
POLLS = os.environ.get("MDPRO_POLLS", "NS-Polls")
BASE = os.environ.get("MDPRO_DIR", "").rstrip("/")
NCOLS = 2
POLLS_DB = {1: ["What do you think of this site?", "D"]}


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
    raise SqlError(e)


def run_query(raw_id):
    """First row of SELECT pn_title, pn_voting FROM md_poll_desc WHERE pn_pollid=<raw_id>."""
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw_id)
    if m:
        return POLLS_DB.get(int(m.group(1)))
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)\s*(?:--\s.*|#.*)?",
                     raw_id, re.I | re.S)
    if not m:
        raise SqlError(raw_id)
    first = POLLS_DB.get(int(m.group(1)))
    if first:
        return first
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return [ev(c) for c in cols]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


def generator():
    if BRAND == "MAXdev":
        return '<meta name="generator" content="MAXdev ' + VERSION + ' - http://www.maxdev.it" />'
    return '<meta name="generator" content="MDPro ' + VERSION + ' - Open Source CMS http://www.maxdev.com. All rights reserved." />'


def page(content):
    return ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
            '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
            '<html xmlns="http://www.w3.org/1999/xhtml">\n<head>\n<title>My Portal</title>\n'
            + generator() + '\n</head>\n<body>\n<table class="main"><tr><td>\n'
            + content + '\n</td></tr></table>\n'
            '<div class="footer">Powered by MD-Pro &copy; MAXdev</div>\n</body></html>')


def results(title, booth, fatal):
    out = ('<center><font class="pn-title">Current Poll Results</font></center>\n'
           '<br><span class="pn-normal"><b>' + title + '</b></span><br><br>')
    if fatal:
        # pollResultsChart(): "... WHERE (pn_pollid=<id> AND ...)" fails, $result is false
        return out + ("<br />\n<b>Fatal error</b>:  Call to a member function Close() on a "
                      "non-object in <b>/var/www/includes/blocks/poll.php</b> on line <b>442</b><br />\n")
    out += ('<table border="0" width="100%"><tr><td>Great</td><td>60 %</td></tr>'
            '<tr><td>Not bad</td><td>40 %</td></tr></table>\n'
            '<p style="text-align:center"><span class="pn-normal"><b>Total Votes: 5</b><br>'
            '</span><span class="pn-sub">One vote per day</span><span class="pn-normal"><br><br>'
            '[ <a class="pn-normal" href="modules.php?op=modload&amp;name=' + POLLS
            + '&amp;file=index&amp;pollID=' + booth + '">Voting</a> | '
            '<a class="pn-normal" href="modules.php?op=modload&amp;name=' + POLLS
            + '&amp;file=index">Other Polls</a> ]</span></p>')
    return out


GET_FILTER = re.compile(r".*\s(or|and)\s.*(=|like).*", re.I | re.S)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, page("<h2>Welcome to My Portal</h2><p>News: MAXdev 1.083 and MDPro 1.083 "
                                        "release notes are out.</p>"))
        if url.path != BASE + "/modules.php":
            return self._send(404, "<h1>Not Found</h1>")
        for vals in q.values():
            for v in vals:
                if GET_FILTER.match(v) or '"' in v:
                    return self._send(302, "", extra={"Location": "index.php"})
        op = q.get("op", [""])[0] or "modload"
        if op != "modload":
            return self._send(200, "Sorry, you can't access this file directly...")
        name = q.get("name", [""])[0]
        if POLLS == "none" or name != POLLS:
            return self._send(200, ("<br />\n<b>Warning</b>:  include(modules/" + html.escape(name)
                                    + "/index.php): failed to open stream: No such file or directory"
                                    " in <b>/var/www/modules.php</b> on line <b>105</b><br />\n"
                                    "modules/" + html.escape(name) + "/index.php"))
        raw = q.get("pollID", [None])[0]
        req = q.get("req", [""])[0]
        if raw is None or req != "results" or intval(raw) <= 0:
            return self._send(200, page('<center><font class="pn-title">Polls</font></center>'
                                        '<ul><li><a href="modules.php?op=modload&amp;name=' + POLLS
                                        + '&amp;file=index&amp;pollID=1">What do you think of this'
                                        ' site?</a></li></ul>'))
        if MODE == "reflect":
            return self._send(200, page(results("Poll " + html.escape(raw) + " not found", "1", False)))
        if not VULN_MODE:
            row = POLLS_DB.get(intval(raw))
            return self._send(200, page(results(row[0] if row else "", str(intval(raw)), False)))
        injected = not re.fullmatch(r"\s*\d+\s*", raw)
        try:
            row = run_query(raw)
        except SqlError:
            row = None
        if row is None and not injected:
            # unknown numeric id: ADOdb returns an empty recordset — empty title
            return self._send(200, page(results("", raw, False)))
        if row is None:
            # list($holdtitle, ...) = $result->fields on a false result: fatal, nothing printed
            return self._send(200, ("<br />\n<b>Fatal error</b>:  Call to a member function on a "
                                    "non-object in <b>/var/www/includes/blocks/poll.php</b> on line "
                                    "<b>393</b><br />\n"))
        return self._send(200, page(results(row[0], raw, injected)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
