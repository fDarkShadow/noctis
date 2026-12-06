#!/usr/bin/env python3
"""Devana 1.6.6 mock — CVE-2010-2673 (profile_view.php id SQL injection).

profile_view.php?id=N runs, as in the real func.php towns():
    select * from towns where owner=$id order by isCapital desc
and prints each town row's name (3rd of the 21 columns) as
    <td><a class='q_link' href='map.php?x=..&y=..'>NAME</a></td>
id first goes through clean() (1.5.3+): " ' \\ = ; : are removed.

DEVANA_MODE:
  vuln     id reaches the query raw: a number lists that player's towns; a
           "<n> UNION [ALL] SELECT c1..cK-- " payload adds one row built from the selected
           values when K == 21 (MySQL: concat(0x<hex>,a*b), a*b, version(), integers);
           any other column count is an SQL error → no town listed (the page still renders).
  patched  id is cast to an integer before the query (the UNION part is dropped).
  reflect  id is echoed raw into the page (profile header and the "write message"
           link) but never evaluated — a page that only reflects the parameter; TN.
DEVANA_DIR: install prefix (default "/" = web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus
from mocklib import serve

MODE = os.environ.get("DEVANA_MODE", "patched")
DIR = os.environ.get("DEVANA_DIR", "/").rstrip("/")

# owner -> towns (id, owner, name, population, isCapital, ...) — 21 columns in the real table
TOWNS = {1: [(1, 1, "Ironhold", 412, 1), (4, 1, "Ravenmoor", 133, 0)],
         2: [(2, 2, "Westmarch", 287, 1)]}
USERS = {1: "admin", 2: "bran"}

HOME = """<html>
<link rel='stylesheet' type='text/css' href='default/1/default.css'>
<head>
<title>Devana - mmo browser strategy game - home</title>
</head>
<body class="q_body">
<div align="center">
<table class="q_table"><tr><td class="td_logo"><img src='default/1/logo.jpg'></td></tr>
<tr><td class="td_top_menu"><a class='q_link' href='index.php'>home</a> | <a class='q_link' href='login.php'>login</a> | <a class='q_link' href='register.php'>register</a></td></tr>
<tr><td class="td_content">Devana is an open source project !</td></tr></table>
<p><font face='Fixedsys' color='orange'>Devana created by Busuioc Andrei.</font> Online at <a class='q_link' href='http://devana.eu'>devana.eu</a></br></div>
</body>
</html>
"""


def clean(s):
    # strip_tags / htmlspecialchars are no-ops on the payloads used here
    for ch in ('"', "'", "\\", "=", ";", ":"):
        s = s.replace(ch, "")
    return s.replace("%20", "")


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


def mysql_value(expr):
    """Evaluate the few MySQL expressions a UNION column may carry; None = SQL error."""
    e = expr.strip()
    if re.fullmatch(r"-?\d+", e):
        return e
    m = re.fullmatch(r"(\d+)\s*\*\s*(\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"(?i)version\(\)", e):
        return "5.0.51a-24+lenny5"
    if re.fullmatch(r"0x([0-9a-fA-F]{2})+", e):
        return bytes.fromhex(e[2:]).decode("latin-1")
    m = re.fullmatch(r"(?i)concat\((.*)\)", e)
    if m:
        parts = [mysql_value(p) for p in split_top(m.group(1))]
        return None if any(p is None for p in parts) else "".join(parts)
    return None


def towns_query(raw_id):
    """Rows of: select * from towns where owner=<raw_id> order by isCapital desc."""
    m = re.match(r"\s*(-?\d+)\s*(.*)$", raw_id, re.S)
    if not m:
        return []                         # SQL syntax error
    owner, rest = int(m.group(1)), m.group(2)
    rows = list(TOWNS.get(owner, []))
    if not rest.strip():
        return rows
    u = re.fullmatch(r"(?is)union\s+(?:all\s+)?select\s+(.*?)\s*--(?:\s.*)?", rest)
    if not u:
        return []                         # SQL syntax error
    cols = split_top(u.group(1))
    if len(cols) != 21:
        return []                         # "different number of columns"
    vals = [mysql_value(c) for c in cols]
    if any(v is None for v in vals):
        return []
    try:
        pop = int(vals[3])
    except ValueError:
        pop = 0
    rows.append((vals[0], vals[1], vals[2], pop, vals[4]))
    return rows


def profile_page(raw_id):
    if MODE == "patched":
        m = re.match(r"\s*(-?\d+)", raw_id)
        owner = int(m.group(1)) if m else 0
        rows = list(TOWNS.get(owner, []))
        shown = str(owner)
    elif MODE == "reflect":
        m = re.match(r"\s*(-?\d+)", raw_id)
        rows = list(TOWNS.get(int(m.group(1)) if m else 0, []))
        shown = raw_id
    else:
        rows = towns_query(raw_id)
        shown = raw_id
    m = re.match(r"\s*(\d+)", raw_id)
    name = USERS.get(int(m.group(1)) if m else 0, "")
    if MODE == "reflect":
        name = raw_id
    cells = ""
    for r in rows:
        cells += ("<tr>\n              <td><a class='q_link' href='map.php?x=3&y=7'>%s</a></td>\n"
                  "              <td>%s</td>\n              <td>(3, 7)</td>\n"
                  "\t\t\t  <td><a class='q_link' href='msg.php?msg='>view</a></td>\n            </tr>"
                  % (r[2], r[3]))
    return """<html>
<link rel='stylesheet' type='text/css' href='default/1/default.css'>
<head>
<title>Devana - mmo browser strategy game - profile view</title>
</head>
<body class="q_body">
<div align="center">
<table class="q_table" style="border-collapse: collapse" width="400" border="1">
            <tr>
              <td class='head_table' colspan="2" align="center">%s</td>
            </tr>
            <tr><td align="center">towns</td><td align="center">%d</td></tr>
</table>
          <table class="q_table" style="border-collapse: collapse" width="400" border="1">
            <tr><td>Town name</td><td>population</td><td>coords</td><td>description</td></tr>
            %s
          </table>
          options:</br>
        <a class="q_link" href="writemsg.php?name=%s">write message</a></br>
<p><font face='Fixedsys' color='orange'>Devana created by Busuioc Andrei.</font></div>
</body>
</html>
""" % (name, len(rows), cells, shown)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str): body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if not path.startswith(DIR + "/"):
            return self._send(404, "Not found", "text/plain")
        page = path[len(DIR):]
        if page in ("/", "/index.php"):
            return self._send(200, HOME)
        if page == "/profile_view.php":
            params = {}
            for kv in query.split("&"):
                k, _, v = kv.partition("=")
                params.setdefault(unquote_plus(k), unquote_plus(v))
            if "id" not in params:
                return self._send(302, "", headers={"Location": "index.php"})
            return self._send(200, profile_page(clean(params["id"])))
        return self._send(404, "Not found", "text/plain")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
