#!/usr/bin/env python3
"""BizDB (CNC Technology) bizdb1-search.cgi mock — CVE-2000-0287.

The real CGI hands the `dbname` parameter to a two-argument Perl open() without
sanitising it, so `dbname=;<cmd>|` turns the open into a pipe read: the shell
runs <cmd> and the script reads its output as database records. The vendor's
only "protection" is a Referer check, defeated by sending a Referer header.

Modes (BIZDB_MODE):
  vuln     — emulates the injected command and prints its output as records.
  blind    — emulates the command (sleep, wget/curl callback) but shows no records.
  reflect  — echoes the raw dbname value back, never executes it (FP trap).
  patched  — script present but rejects any dbname that is not [A-Za-z0-9_-].

Only the commands the noctis feed sends are emulated (echo with $((a+b)),
sleep N, wget/curl to the OOB URL); nothing is passed to a real shell.
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BIZDB_MODE", "patched")
CGI_RE = re.compile(r"^/cgi-bin/bizdb1-search\.cgi$")


def run_segment(seg, out):
    seg = seg.strip()
    m = re.fullmatch(r"echo\s+(\S*?)\$\(\((\d+)\+(\d+)\)\)(\S*)", seg)
    if m:
        out.append(m.group(1) + str(int(m.group(2)) + int(m.group(3))) + m.group(4))
        return
    m = re.fullmatch(r"echo\s+(.*)", seg)
    if m:
        out.append(m.group(1))
        return
    m = re.fullmatch(r"sleep\s+(\d+)", seg)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return
    m = re.search(r"\b(?:wget|curl)\b.*?(https?://\S+)", seg)
    if m:
        url = m.group(1).replace("$()", "")
        try:
            urllib.request.urlopen(url, timeout=5).read()
        except Exception:
            pass


def emulate(dbname):
    """Mimic `open(DB, "$dbdir/$dbname")`: a trailing | makes it a pipe read."""
    if not dbname.endswith("|"):
        return []
    out = []
    shell = dbname[:-1]
    # `||` runs the right side only when the left failed: the emulated wget
    # always "succeeds", so keep the first alternative of each segment.
    for seg in shell.split(";"):
        run_segment(seg.split("||")[0], out)
    return out


def page(title, inner):
    return (
        "<html><head><title>BizDB Search Results</title></head><body>\n"
        f"<h1>{title}</h1>\n{inner}\n"
        "<hr><small>BizDB 1.0 &copy; CNC Technology</small></body></html>\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if not CGI_RE.match(parts.path):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        # Split the raw query on & then unquote each value ("+" is not decoded,
        # like CGI.pm under a verbatim %2B).
        params = {}
        for kv in parts.query.split("&"):
            k, _, v = kv.partition("=")
            params[unquote(k)] = unquote(v)
        referer = self.headers.get("Referer", "")
        if "bizdb1-search.cgi" not in referer:
            self._send(200, page("Error", "<p>Access denied: please use the BizDB search form.</p>"))
            return
        dbname = params.get("dbname", "")
        if not dbname:
            self._send(200, page("BizDB Search", "<p>No database selected.</p>"))
            return
        if MODE == "patched":
            if not re.fullmatch(r"[A-Za-z0-9_-]+", dbname):
                self._send(200, page("Error", "<p>Invalid database name.</p>"))
                return
            self._send(200, page("BizDB Search", "<p>0 records found.</p>"))
            return
        if MODE == "reflect":
            self._send(200, page("Error", f"<p>Cannot open database {dbname}</p>"))
            return
        records = emulate(dbname)
        if MODE == "blind" or not records:
            self._send(200, page("BizDB Search", "<p>0 records found.</p>"))
            return
        rows = "\n".join(f"<tr><td>{r}</td></tr>" for r in records)
        self._send(200, page("BizDB Search", f"<p>{len(records)} records found.</p>\n<table>\n{rows}\n</table>"))

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
