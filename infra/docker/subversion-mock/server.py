#!/usr/bin/env python3
"""svnserve mock for CVE-2004-0413 (Subversion < 1.0.5 svn:// protocol parser
integer overflow).

Listens on the svn port 3690 (raw svn:// protocol, no HTTP) and plays the first
round trip of an svnserve 1.0.x session, the way subversion/svnserve/serve.c
does in 1.0.4 / 1.0.5:

  server → ( success ( 1 2 ( ANONYMOUS ) ( edit-pipeline ) ) )
  client → ( 2 ( edit-pipeline ) <len>:<url> )
  server → ( failure ( ( 210005 <len>:No repository found in '<url>'
                         <len>:<__FILE__> <__LINE__> ) ) )

svnserve 1.0.x writes the svn_error_t's __FILE__ in every failure tuple, and
the Subversion build compiles every source as $(abs_srcdir)/subversion/...,
so a server built from a release tarball leaks its source tree path, e.g.
/usr/src/subversion-1.0.4/subversion/svnserve/serve.c.

  SVN_MODE=vuln    : 1.0.4 build — the path names subversion-1.0.4
  SVN_MODE=patched : 1.0.5 build — the path names subversion-1.0.5
  SVN_MODE=modern  : 1.14 svnserve (checked by hand against svnserve 1.14.3):
                     protocol-2-only greeting, empty file name in failures
                     ("0: 0")

String parsing follows read_item() in libsvn_ra_svn/marshal.c:
  - 1.0.5+ (patched, modern): the byte after a string must be whitespace,
    otherwise "Malformed network data" and the connection is dropped without
    anything written;
  - 1.0.4 and older (vuln): read_item() returns right after the string, so the
    byte after it is consumed and never checked — `24:svn://host/svn/VT-Testr0x`
    is accepted as 'svn://host/svn/VT-Testr0' and answered with a failure.
"""
import os
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE = os.environ.get("SVN_MODE", "patched")
PORT = int(os.environ.get("SVN_PORT", "3690"))

GREETING = {
    "vuln": b"( success ( 1 2 ( ANONYMOUS ) ( edit-pipeline ) ) ) ",
    "patched": b"( success ( 1 2 ( ANONYMOUS ) ( edit-pipeline ) ) ) ",
    "modern": b"( success ( 2 2 ( ) ( edit-pipeline svndiff1 accepts-svndiff2 "
              b"absent-entries commit-revprops depth log-revprops atomic-revprops "
              b"partial-replay inherited-props ephemeral-txnprops file-revs-reverse "
              b"list ) ) ) ",
}
SRC_FILE = {
    "vuln": "/usr/src/subversion-1.0.4/subversion/svnserve/serve.c",
    "patched": "/usr/src/subversion-1.0.5/subversion/svnserve/serve.c",
    "modern": "",
}
# SVN_SRC_VERSION overrides the version named in the leaked source path (used by
# CVE-2004-1438, which needs 1.0.5 and 1.0.6 builds that both accept the request).
if os.environ.get("SVN_SRC_VERSION") and MODE != "modern":
    SRC_FILE[MODE] = "/usr/src/subversion-%s/subversion/svnserve/serve.c" % os.environ["SVN_SRC_VERSION"]
SRC_LINE = {"vuln": 1004, "patched": 1004, "modern": 0}

# ( <ver> ( <caps> ) <len>:<url> ...
CLIENT_HEAD = re.compile(rb"^\s*\(\s*(\d+)\s+\(\s*[A-Za-z0-9\- ]*\)\s+(\d+):")


def svn_str(s: str) -> bytes:
    b = s.encode()
    return b"%d:" % len(b) + b


def read_request(conn: socket.socket) -> bytes:
    buf = b""
    while len(buf) < 4096:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
        if buf.count(b"(") and buf.count(b"(") <= buf.count(b")"):
            break
    return buf


def handle(conn: socket.socket) -> None:
    try:
        conn.settimeout(10)
        conn.sendall(GREETING.get(MODE, GREETING["patched"]))
        req = read_request(conn)
        m = CLIENT_HEAD.match(req)
        if not m:
            return  # malformed: dropped, nothing written
        ver, length = int(m.group(1)), int(m.group(2))
        start = m.end()
        url = req[start:start + length]
        after = req[start + length:start + length + 1]
        if len(url) != length or len(after) != 1:
            return
        if MODE != "vuln" and after not in (b" ", b"\n", b"\t", b"\r"):
            return  # 1.0.5+: "Malformed network data", dropped, nothing written
        if ver != 2:
            return
        url_s = url.decode(errors="replace")
        msg = "No repository found in '%s'" % url_s
        reply = (b"( failure ( ( 210005 " + svn_str(msg) + b" "
                 + svn_str(SRC_FILE.get(MODE, "")) + b" %d ) ) ) " % SRC_LINE.get(MODE, 0))
        conn.sendall(reply)
    except (OSError, ValueError):
        pass
    finally:
        conn.close()


def serve_svn() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"Not found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    threading.Thread(target=serve_svn, daemon=True).start()
    if os.environ.get("SVN_ONLY") != "1":
        from mocklib import serve  # provided by noctis/py-mock-base
        serve(Handler, HTTPServer)
    else:
        threading.Event().wait()
