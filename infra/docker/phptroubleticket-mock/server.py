#!/usr/bin/env python3
"""Mock for CVE-2010-1089 — Phptroubleticket vedi_faq.php "id" SQL injection.

Vuln (vedi_faq.php, Phptroubleticket 2.x and earlier, no authentication). The source is no
longer published; the shape follows the public advisory (EDB-11609): the id value is
pasted unquoted into a 4-column SELECT and column 2 is printed —
    $id = $_GET['id'];
    $res = mysql_query("SELECT id, domanda, risposta, categoria FROM faq WHERE id=$id");
    $row = mysql_fetch_array($res);
    echo "<h2>" . $row[1] . "</h2><p>" . $row[2] . "</p>";
A tiny evaluator emulates MySQL/MariaDB for a UNION [ALL] SELECT row (0x hex literals,
integers, a*b, CONCAT()); "/**/", "-- " and "#" comments are honoured.

PTT_MODE:
  vuln     — the query above.
  patched  — id is cast with intval() (no fixed release exists: this is a hardened
             install). The UNION never runs.
  reflect  — (TN) the raw id value is printed in the page heading, unevaluated.
PTT_DIR (e.g. /phpticket) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PTT_MODE", "patched")
BASE = os.environ.get("PTT_DIR", "").rstrip("/")
NCOLS = 4
# id, domanda (question), risposta (answer), categoria
FAQ = [
    ["1", "Come apro un nuovo ticket?", "Dal menu Nuovo ticket, compilando il modulo.", "1"],
    ["2", "Come cambio la password?", "Dal proprio profilo utente.", "1"],
]

TOP = ("<html>\n<head>\n<title>Assistenza - phptroubleticket</title>\n"
       "<link rel=\"stylesheet\" href=\"stile.css\" type=\"text/css\">\n</head>\n<body>\n"
       "<div id=\"menu\"><a href=\"index.php\">Home</a> | <a href=\"faq.php\">FAQ</a> | "
       "<a href=\"nuovo_ticket.php\">Nuovo ticket</a></div>\n")
BOTTOM = ("\n<div id=\"footer\">Powered by phptroubleticket.org</div>\n</body>\n</html>\n")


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
    raise SqlError("syntax")


def run_query(idv):
    """Rows of "SELECT id, domanda, risposta, categoria FROM faq WHERE id=$id"."""
    s = re.sub(r"/\*.*?\*/", " ", idv, flags=re.S)
    s = re.split(r"#|--\s", s, maxsplit=1)[0]
    m = re.fullmatch(r"\s*(-?\d+)\s*(?:union\s+(?:all\s+)?select\s+(.*?))?\s*", s, re.I | re.S)
    if not m:
        raise SqlError("syntax")
    rows = [f for f in FAQ if f[0] == str(int(m.group(1)))]
    if m.group(2) is not None:
        cols = split_top(m.group(2))
        if len(cols) != NCOLS:
            raise SqlError("The used SELECT statements have a different number of columns")
        rows = rows + [[ev(c) for c in cols]]
    return rows


def php_intval(v):
    m = re.match(r"\s*([+-]?\d+)", v)
    return int(m.group(1)) if m else 0


FETCH_WARN = ("<br />\n<b>Warning</b>:  mysql_fetch_array(): supplied argument is not a "
              "valid MySQL result resource in <b>/var/www/phptt/vedi_faq.php</b> "
              "on line <b>12</b><br />\n")


def render_faq(rows, warn="", heading=None):
    if not rows:
        return TOP + warn + "<h2></h2><p></p>" + BOTTOM
    row = rows[0]
    title = row[1] if heading is None else heading
    return TOP + "<h2>" + (title or "") + "</h2><p>" + (row[2] or "") + "</p>" + BOTTOM


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, TOP + "<h1>Benvenuto nel sistema di assistenza</h1>" + BOTTOM)
        if url.path != BASE + "/vedi_faq.php":
            return self._send(404, "<h1>Not Found</h1>")
        idv = q.get("id", [""])[0]
        if MODE == "reflect":
            return self._send(200, render_faq([FAQ[0]], heading="FAQ n. " + idv))
        if MODE == "patched":
            n = str(php_intval(idv))
            return self._send(200, render_faq([f for f in FAQ if f[0] == n]))
        try:
            rows = run_query(idv)
        except SqlError:
            return self._send(200, render_faq([], FETCH_WARN))
        return self._send(200, render_faq(rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
