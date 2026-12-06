#!/usr/bin/env python3
"""Mock for Appnitro MachForm download.php — SQL injection (CVE-2018-6410).

MachForm is commercial; the mock follows the public advisory (EDB-44804, Amine
Taouirsa): download.php base64-decodes q, parse_str()s it into el / id / hash /
form_id and runs
    select {$field_name} from `ap_form_{$form_id}` where id=?
printing the MySQL error of a failing query ("Query Failed: <PDO message>").

Modes (MACHFORM_MODE):
  vuln     el and form_id pasted raw. A tiny evaluator emulates MySQL: the table named
           right after "from `" must exist (ap_form_elements, ap_forms, ap_users and
           ap_form_<MACHFORM_FORM_ID>), otherwise "Table ... doesn't exist"; then an
           EXTRACTVALUE(1,CONCAT(...)) anywhere in the query raises
           "XPATH syntax error: '<value>'" (0x hex, integers, a*b, CONCAT()).
           Before the error the SQL text is dumped, as PDO debugDumpParams() does.
  patched  4.2.3: el / form_id / id cast to integers; the query fails on the
           unknown column / table without any user value -> "File not found".
  reflect  no SQL runs; the decoded q is echoed back raw (FP guard: the marker
           operands appear, never their product).
MACHFORM_FORM_ID (default 58009): the only form table besides the core ones; set it to
1 so the el probe (form 1) can succeed.
MACHFORM_INT_FORM_ID=1 casts form_id to an integer in vuln mode (el still raw), so
only the el probe can succeed — it exercises the feed's second branch.
MACHFORM_DIR (e.g. /machform) serves the application under a sub-directory.
"""
import base64
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MACHFORM_MODE", "patched")
BASE = os.environ.get("MACHFORM_DIR", "").rstrip("/")
FORM_ID = os.environ.get("MACHFORM_FORM_ID", "58009")
INT_FORM_ID = os.environ.get("MACHFORM_INT_FORM_ID", "") == "1"
TABLES = {"ap_form_elements", "ap_forms", "ap_users", "ap_settings", "ap_form_" + FORM_ID}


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
    m = re.fullmatch(r"\(?\s*(-?\d+)\s*\*\s*(-?\d+)\s*\)?", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError("SQLSTATE[42000]: Syntax error or access violation: 1064")


def find_call(q, name):
    """Return the argument text of the first name( ... ) with balanced parens."""
    i = q.lower().find(name.lower() + "(")
    if i < 0:
        return None
    j, depth = i + len(name), 0
    for k in range(j, len(q)):
        if q[k] == "(":
            depth += 1
        elif q[k] == ")":
            depth -= 1
            if depth == 0:
                return q[j + 1:k]
    raise SqlError("SQLSTATE[42000]: Syntax error or access violation: 1064")


def run_query(q):
    if q.count("`") % 2:
        raise SqlError("SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax")
    m = re.search(r"from `([^`]*)`", q)
    if not m or m.group(1) not in TABLES:
        name = m.group(1) if m else "?"
        raise SqlError("SQLSTATE[42S02]: Base table or view not found: 1146 Table 'machform." + name + "' doesn't exist")
    args = find_call(q, "EXTRACTVALUE")
    if args is not None:
        parts = split_top(args)
        if len(parts) != 2:
            raise SqlError("SQLSTATE[42000]: Syntax error or access violation: 1582")
        raise SqlError("SQLSTATE[HY000]: General error: 1105 XPATH syntax error: '" + ev(parts[1]) + "'")
    if not re.fullmatch(r"select (element_\d+|\d+) from `[^`]*` where id=\?", q):
        raise SqlError("SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax")
    return []


def php_parse_str(s):
    out = {}
    for part in s.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        out[urllib.parse.unquote_plus(k)] = urllib.parse.unquote_plus(v)
    return out


def php_int(v):
    m = re.match(r"\s*([+-]?\d+)", v or "")
    return int(m.group(1)) if m else 0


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
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, "<html><head><title>MachForm Admin Panel</title></head>"
                                   "<body><form action='index.php' method='post'>"
                                   "<input name='admin_username'><input name='admin_password' type='password'>"
                                   "</form><p>MachForm</p></body></html>\n")
        if url.path != BASE + "/download.php":
            return self._send(404, "<h1>Not Found</h1>")
        qs = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw = qs.get("q", [""])[0].strip()
        try:
            decoded = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("latin1")
        except Exception:
            decoded = ""
        params = php_parse_str(decoded)
        if MODE == "reflect":
            return self._send(200, "<p>Invalid request: " + decoded + "</p>")
        if MODE == "patched":
            # integers only: no user text reaches the SQL, no file matches the hash
            php_int(params.get("form_id")), php_int(params.get("el")), php_int(params.get("id"))
            return self._send(200, "<p>Error. File not found.</p>")
        form_id = params.get("form_id", "")
        if INT_FORM_ID:
            form_id = str(php_int(form_id))
        query = "select " + params.get("el", "") + " from `ap_form_" + form_id + "` where id=?"
        try:
            run_query(query)
        except SqlError as e:
            dump = "SQL: [%d] %s\nParams:  1\n" % (len(query), query)
            return self._send(200, dump + "Query Failed: " + str(e))
        return self._send(200, "<p>Error. File not found.</p>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
