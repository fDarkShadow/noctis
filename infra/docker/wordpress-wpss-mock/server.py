#!/usr/bin/env python3
# Mock for CVE-2014-8363 / CVE-2014-8364 — WordPress Spreadsheet (wpSS) 0.62,
# wp-content/plugins/wpSS/ss_handler.php (no authentication).
#
# The real script copies $_GET['ss_id'] into $id and ss_load($id) runs
#     SELECT * FROM wp_spreadsheet WHERE id='$id'      (0 rows → ss_new() inserts a blank row)
#     SELECT * FROM wp_spreadsheet WHERE id = $id;     (row printed: ss_tablehtml, ss_name, ...)
# then SS_footer.php prints $id raw in <form action="ss_handler.php?ss_id=$id&...">.
# This mock emulates both queries on an EMPTY 4-column table (id, ss_tablehtml,
# ss_name, ss_description): a UNION SELECT of 4 columns whose values are integers,
# hex literals or CONCAT() of those and a*b products is evaluated like MySQL would;
# anything else returns no row. /* */ comments and a trailing # comment are honoured.
#
# WPSS_MODE
#   vuln      : 0.62 behaviour above (SQL injection + raw reflection).
#   patched   : a fixed handler — ss_id is cast to an integer before both queries and
#               escaped in the page (no SQL evaluation, no reflection).
#   xss_only  : ss_id is bound as a parameter (no SQL injection) but still echoed raw
#               — the SQLi feed must stay clean (the reflected expression is not
#               the computed product), the XSS feed must fire.
#   static    : a page that always prints the well-known
#               <script>alert(document.cookie);</script> and a "NOCTIS...END"
#               string — both feeds must stay clean.
#   echo      : a honeypot / debug page that answers EVERY request 200 with the raw
#               request inside <pre> — the XSS feed must stay clean.
# WPSS_MAGIC_QUOTES
#   off (default) / on : PHP magic_quotes_gpc — ' " \ in ss_id get a backslash.
# WPSS_DIR
#   WordPress install path, default "/wordpress"; every other path answers 404.
# WPSS_LOG
#   when set, every inserted blank row (ss_new()) is appended to this file — used to
#   check that the feeds write nothing.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("WPSS_MODE", "patched")
MAGIC = os.environ.get("WPSS_MAGIC_QUOTES", "off") == "on"
DIR = os.environ.get("WPSS_DIR", "/wordpress")
LOG = os.environ.get("WPSS_LOG", "")
SCRIPT = DIR + "/wp-content/plugins/wpSS/ss_handler.php"

HEADER = (
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n<html>\n  <head>\n'
    "    <title>WordPress Spreadsheet 0.6</title>\n"
    '    <script language="javascript" src="js/spreadsheet_engine.js?version=1.01"></script>\n'
    '  </head>\n  <body onload="return TrimPath.init()">\n'
    "    <DIV class=spreadsheetEditor id=s1_spreadsheetEditor>\n"
)


def footer(id_html, name, desc):
    return (
        "    </DIV>\n"
        '  <form name="ss_handler" method="POST" action="ss_handler.php?ss_id='
        + id_html + '&display=&edit=">\n'
        '    <INPUT value="' + name + '" id=ss_name size=35 name=ss_name>\n'
        '    <INPUT id=ss_description size=35 name=ss_description value="' + desc + '">\n'
        '    <input type="submit" name="ss_load" value="Reload">\n'
        "  </form>\n  </body>\n</html>\n"
    )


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
    return [c.strip() for c in out]


def eval_expr(e):
    """Tiny MySQL expression evaluator: int, 0xHEX, a*b, CONCAT(...)."""
    e = e.strip()
    if re.fullmatch(r"-?\d+", e):
        return e
    if re.fullmatch(r"0x(?:[0-9a-fA-F]{2})+", e):
        return bytes.fromhex(e[2:]).decode("latin-1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    m = re.fullmatch(r"(?i)concat\((.*)\)", e)
    if m:
        parts = [eval_expr(p) for p in split_top(m.group(1))]
        if any(p is None for p in parts):
            return None
        return "".join(parts)
    return None


def strip_comments(sql):
    """Remove /* */ comments and a # comment outside string literals."""
    out, i, quote = "", 0, None
    while i < len(sql):
        ch = sql[i]
        if quote:
            if ch == "\\" and i + 1 < len(sql):
                out += sql[i:i + 2]
                i += 2
                continue
            if ch == quote:
                if sql[i + 1:i + 2] == quote:
                    out += ch * 2
                    i += 2
                    continue
                quote = None
            out += ch
        elif ch in "'\"":
            quote = ch
            out += ch
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            if j < 0:
                return None  # unterminated comment: syntax error
            i = j + 2
            out += " "
            continue
        elif ch == "#" or sql.startswith("-- ", i):
            break
        else:
            out += ch
        i += 1
    if quote:
        return None  # unterminated string: syntax error
    return out


def run_select(where):
    """SELECT * FROM wp_spreadsheet WHERE <where> on an empty table → rows."""
    sql = strip_comments(where)
    if sql is None:
        return None
    sql = sql.strip().rstrip(";").strip()
    parts = re.split(r"(?i)\s+union\s+(?:all\s+)?select\s+", sql)
    first = parts[0]
    # The WHERE part itself: id = <int> or id = '<string>' on an empty table → no row.
    if not re.fullmatch(r"(?is)id\s*=\s*(-?\d+|'(?:[^'\\]|\\.|'')*')", first):
        return None
    rows = []
    for sel in parts[1:]:
        cols = split_top(sel)
        if len(cols) != 4:
            return None  # different number of columns: SQL error
        vals = [eval_expr(c) for c in cols]
        if any(v is None for v in vals):
            return None
        rows.append(vals)
    return rows


def magic(s):
    return s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"') if MAGIC else s


def echo_page(h):
    """Raw-request echo (debug page / honeypot): request line, headers and body
    inside <pre>, plus the percent-decoded text, for EVERY path and method."""
    n = int(h.headers.get("Content-Length") or 0)
    body = h.rfile.read(n).decode("latin-1") if n else ""
    raw = h.requestline + "\r\n" + str(h.headers) + "\r\n" + body
    out = ("<html><body><pre>" + raw + "</pre>\n" + unquote_plus(unquote(raw)) + "\n</body></html>").encode("latin-1", "replace")
    h.send_response(200)
    h.send_header("Content-Type", "text/html")
    h.send_header("Content-Length", str(len(out)))
    h.end_headers()
    h.wfile.write(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            echo_page(self)
            return
        url = urlsplit(self.path)
        if url.path != SCRIPT:
            self._send(404, "<h1>Not Found</h1>")
            return
        raw = None
        for kv in url.query.split("&"):
            if kv.startswith("ss_id="):
                raw = unquote(kv[len("ss_id="):])
                break
        if raw is None:
            self._send(200, "Wordpress Spreadsheet: No ss_id in URL" + HEADER + footer("", "", ""))
            return
        if MODE == "static":
            self._send(200, HEADER + "<p><script>alert(document.cookie);</script> NOCTIS424242END</p>"
                       + footer("1", "New", "Blank spreadsheet"))
            return
        if MODE == "patched":
            m = re.match(r"\s*(-?\d+)", raw)
            n = m.group(1) if m else "0"
            self._send(200, HEADER + footer(html.escape(n), "New", "Blank spreadsheet"))
            return
        idv = magic(raw)
        row = None
        if MODE == "vuln":
            first = run_select("id='" + idv + "'")
            if not first:  # error or 0 rows → ss_new() inserts a blank row
                if LOG:
                    with open(LOG, "a") as f:
                        f.write("ss_new " + raw + "\n")
            second = run_select("id = " + idv + ";")
            row = second[0] if second else None
        tablehtml, name, desc = (row[1], row[2], row[3]) if row else ("", "", "")
        self._send(200, HEADER + tablehtml + footer(idv, name, desc))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
