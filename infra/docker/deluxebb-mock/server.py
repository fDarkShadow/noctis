#!/usr/bin/env python3
import html, os, re, ssl, threading
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("DELUXEBB_MODE", "patched") == "vuln"

# topic.php (CVE-2005-2989): vuln builds WHERE (tid='$tid') from the raw
# parameter and evaluates the RLIKE IF(a+b=S,1,0x28) toggle like MySQL does;
# patched casts tid to an integer, so no query ever fails.
# DELUXEBB_TID_CONTEXT=numeric serves an unquoted WHERE tid=$tid instead.
NUMERIC_TID = os.environ.get("DELUXEBB_TID_CONTEXT", "quoted") == "numeric"
TOGGLE_RE = re.compile(r"RLIKE IF\((\d+)\+(\d+)=(\d+),1,0x28\)", re.I)


def topic_query_fails(tid):
    if NUMERIC_TID:
        if "'" in tid:
            return True                  # any quote breaks the numeric context
        m = TOGGLE_RE.search(tid)
        return bool(m) and sum(int(x) for x in m.groups()[:2]) != int(m.group(3))
    if tid.count("'") % 2:
        return True                      # unbalanced quote: syntax error
    if "'" not in tid:
        return False                     # whole value stays inside the string
    m = TOGGLE_RE.search(tid)
    if m:
        a, b, s = (int(x) for x in m.groups())
        return a + b != s                # "(" is an invalid regex
    return False


# Hex 0x53514c2d496e6a656374696f6e2d54657374 decodes to this marker.
MARKER = "SQL-Injection-Test"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if urlsplit(p).path == "/topic.php":
            qs = parse_qs(urlsplit(p).query, keep_blank_values=True)
            tid = qs.get("tid", [""])[0]
            if not VULN_MODE:
                m = re.match(r"\s*(\d+)", tid)
                tid = m.group(1) if m else "0"
            sql = ("SELECT * FROM deluxebb_threads WHERE tid=%s" if NUMERIC_TID
                   else "SELECT * FROM deluxebb_threads WHERE (tid='%s')") % tid
            if VULN_MODE and topic_query_fails(tid):
                self._send(200,
                    "<html><body><b>Error querying the database</b><br>"
                    "DeluxeBB tried to execute: %s<br>"
                    "</body></html>" % html.escape(sql))
            else:
                self._send(200,
                    "<html><body><h1>DeluxeBB</h1>"
                    "<p>The topic you requested does not exist.</p>"
                    "</body></html>")
            return
        # misc.php memberlist action — the injectable qorder parameter.
        if p.startswith("/misc.php") and "sub=memberlist" in p:
            if VULN_MODE and "union" in p.lower() and "qorder=" in p.lower():
                # Vulnerable: the UNION ALL SELECT reflects the marker column into output.
                self._send(200,
                    "<html><body><h1>DeluxeBB Member List</h1>"
                    "<table><tr><td>%s</td></tr></table>"
                    "</body></html>" % MARKER)
            else:
                # Patched (or benign request): normal member list, no reflection.
                self._send(200,
                    "<html><body><h1>DeluxeBB Member List</h1>"
                    "<p>No members found.</p></body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
