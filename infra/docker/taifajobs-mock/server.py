#!/usr/bin/env python3
"""Mock for CVE-2009-0727 — Taifajobs <= 1.0 jobdetails.php jobid SQL injection.

jobdetails.php always answers 200 with the <form name="jobdetails"> page.
Vuln: jobdetails.php?jobid=<id> runs
    SELECT <20 columns> FROM job LEFT JOIN ... WHERE job.jobid = <id>
(id unquoted, last thing in the query) and prints column 1 in the hidden jobid
input and column 7 (jobtitle) in an <h3>. A tiny expression evaluator emulates
MySQL/MariaDB for UNION SELECT rows (0x hex literals, integers, a*b, CONCAT()):
"-- " / "#" comment the rest out, a bare "--" at the very end or nothing after
the select list is fine too (checked on MariaDB 10.11 through PHP); a column-count
mismatch or an unknown expression gives the PHP warning of the real page.
Patched: jobid is cast to int — the UNION is cut off and -1 matches no row.
Reflect (TN): the raw jobid is echoed back unevaluated in the form.
TAIFA_DIR (e.g. /jobs) serves the application under a sub-directory.
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TAIFA_MODE", "patched")
VULN_MODE = MODE == "vuln"
BASE = os.environ.get("TAIFA_DIR", "").rstrip("/")
NCOLS = 20
JOBS = {1: ["1", "1", "Research", "Full time", "Kilifi", "KE", "Data Clerk",
            "Data entry for field studies.", "Enter and check study data.",
            "Diploma", "2008-04-01", "2008-05-01", "", "Kenya", "Kemri-Wtrl",
            "HR Office", "http://example.org", "000", "000", "hr@example.org"]}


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
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw_id)
    if m:
        return JOBS.get(int(m.group(1)))
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)\s*(?:--\s.*|--|#.*)?",
                     raw_id, re.I | re.S)
    if not m:
        raise SqlError(raw_id)
    first = JOBS.get(int(m.group(1)))
    if first:
        return first
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return [ev(c) for c in cols]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


def page(jobid, title, rest):
    return ('<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n'
            "<html><head><title>Kemri-Wtrl - job details</title></head><body>\n"
            '<form action="jobdetails.php" method="POST"  name="jobdetails" id="jobdetails" '
            'enctype="multipart/form-data">\n'
            '<input name="jobid" type="hidden" value="' + jobid + '">\n'
            "<h3>" + title + "</h3>\n" + rest +
            '\n<td colspan="7" align="center">Copyright &copy; Kemri-Wtrl 2008</td>'
            "\n</form></body></html>")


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

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != BASE + "/jobdetails.php":
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw_id = q.get("jobid", [""])[0]
        if MODE == "reflect":
            return self._send(200, page(html.escape(raw_id), "", "No such job: " + raw_id))
        try:
            if VULN_MODE:
                row = run_query(raw_id) if raw_id != "" else None
            else:
                row = JOBS.get(intval(raw_id))
        except SqlError:
            return self._send(200, page(
                "", "", "<b>Warning</b>:  mysql_fetch_object(): supplied argument is not a "
                "valid MySQL result resource in <b>/var/www/jobs/jobdetails.php</b> on line 65"))
        if not row:
            return self._send(200, page("", "", "<span class=\"boldtext\">Category:-</span>  <br>"))
        return self._send(200, page(row[0], row[6],
                                    '<span class="boldtext">Category:-</span> ' + row[2]
                                    + " <br>\n" + row[7]))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
