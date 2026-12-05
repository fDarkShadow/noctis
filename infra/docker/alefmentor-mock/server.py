#!/usr/bin/env python3
"""Mock for CVE-2009-4256 — AlefMentor 2.0 - 2.2 cource.php cont_id / courc_id SQL injection.

cource.php?action=pregled runs
    SELECT naziv, opis FROM am_sadrzaj WHERE id=<cont_id>
    SELECT naziv FROM am_kursevi WHERE id=<courc_id> ORDER BY id   (when courc_id is set)
with both values spliced unquoted, and prints the rows. A failing query dies
with the application's message "Da li si siguran da je to ta baza".
A tiny evaluator emulates MySQL/MariaDB for the values the feed sends:
integers, "<n> AND <a>=<b>", and "<n> UNION SELECT <expr>-- -" (0x hex
literals, integers, a*b, CONCAT()); anything else is a syntax error.

AM_MODE:
  vuln     — values spliced unquoted (both parameters injectable)
  patched  — values cast to int (no error, UNION cut off)
  reflect  — TN: raw values echoed back unevaluated, never an error
  numcheck — TN: any non-numeric value is rejected with the error message
AM_DIR   — serve the application under a sub-directory (e.g. /AlefMentor)
AM_COLS  — column count of the courc_id query (default 1, the PoC layout);
           another value makes the UNION fail so only the differential fires
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AM_MODE", "patched")
BASE = os.environ.get("AM_DIR", "").rstrip("/")
COLS = int(os.environ.get("AM_COLS", "1"))
ERR = "Da li si siguran da je to ta baza"
CONTENT = {21: ["Uvod", "Osnove programiranja"]}
COURSES = {2: ["PHP osnove"]}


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


def run(raw, table, ncols, continues):
    """Rows of SELECT ... WHERE id=<raw> [rest of the query when continues]."""
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw)
    if m:
        return [table[int(m.group(1))]] if int(m.group(1)) in table else []
    m = re.fullmatch(r"\s*(-?\d+)\s+and\s+(-?\d+)\s*=\s*(-?\d+)\s*", raw, re.I)
    if m:
        i = int(m.group(1))
        return [table[i]] if i in table and m.group(2) == m.group(3) else []
    end = r"(?:--\s.*|#.*)" if continues else r"(?:--\s.*|#.*)?"
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)" + end, raw, re.I | re.S)
    if not m:
        raise SqlError(raw)
    cols = split_top(m.group(2))
    if len(cols) != ncols:
        raise SqlError("different number of columns")
    i = int(m.group(1))
    return ([table[i]] if i in table else []) + [[ev(c) for c in cols]]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=windows-1250"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, inner):
        return ("<html><head><title>AlefMentor</title></head><body>"
                + inner + "<div class=\"footer\">AlefMentor</div></body></html>")

    def _cource(self, q):
        if q.get("action", [""])[0] != "pregled":
            return self._send(200, self._page("<p>Kursevi</p>"))
        cont = q.get("cont_id", ["0"])[0]
        courc = q.get("courc_id", [None])[0]
        if MODE == "reflect":
            return self._send(200, self._page(
                "<p>Sadrzaj " + cont + " / kurs " + str(courc) + " nije pronadjen.</p>"))
        if MODE == "numcheck":
            for v in (cont, courc):
                if v is not None and not re.fullmatch(r"-?\d+", v):
                    return self._send(200, ERR)
        try:
            if MODE == "vuln":
                rows = run(cont, CONTENT, 2, False)
                crows = run(courc, COURSES, COLS, True) if courc is not None else []
            else:
                i = intval(cont)
                rows = [CONTENT[i]] if i in CONTENT else []
                j = intval(courc) if courc is not None else None
                crows = [COURSES[j]] if j in COURSES else []
        except SqlError:
            # mysql_query(...) or die("...") — PHP prints the message alone
            return self._send(200, ERR)
        html = "".join("<h2>" + r[0] + "</h2><p>" + r[1] + "</p>" for r in rows)
        html += "".join("<h3>" + r[0] + "</h3>" for r in crows)
        return self._send(200, self._page(html or "<p>Nema sadrzaja.</p>"))

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, self._page(
                '<a href="cource.php?action=pregled&cont_id=21&courc_id=2">PHP osnove</a>'))
        if url.path == BASE + "/cource.php":
            return self._cource(q)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
