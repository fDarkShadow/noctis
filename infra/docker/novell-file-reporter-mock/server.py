#!/usr/bin/env python3
"""Novell File Reporter agent (NFRAgent.exe) — /FSF/CMD mock
(CVE-2012-4957 SRS record PATH, CVE-2012-4958 FSFUI record FILE).

The agent takes POST /FSF/CMD with a body made of an upper-case MD5 signature
followed by an XML record; the signature is MD5("SRS" + record + "SERVER") and
a record with a wrong signature is refused.

NFR_MODE=vuln     NFR Agent 1.0.4.3 (File Reporter 1.0.2):
                    - FSFUI record, UICMD 126: FILE is resolved under the
                      agent's install directory without checking "..", the
                      file is returned inside <CFILE><![CDATA[...]]></CFILE>
                      (CVE-2012-4958);
                    - SRS record, OPERATION 4 / CMD 103: PATH is opened as
                      given (full path name) and the raw bytes are returned
                      (CVE-2012-4957).
NFR_MODE=patched  fixed agent: traversal / paths outside the agent's data
                  directory are refused with a non-zero <STATUS>.

Run-time knobs (inventory container_env):
  NFR_OS=windows|windows2000|linux   OS the agent runs on (default windows):
                     windows has C:\\windows\\win.ini, windows2000 only
                     C:\\boot.ini + C:\\WINNT\\win.ini, linux /etc/passwd
  NFR_VULN=all|fsfui|srs             which record handler is vulnerable
                                     (default all)
  NFR_PATCHED_STYLE=status|echo      patched answer: bare error status
                     (default) or an error message that quotes the requested
                     path back (reflection must not count as a file read)
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("NFR_MODE", "patched") == "vuln"
TARGET_OS = os.environ.get("NFR_OS", "windows").lower()
VULN = os.environ.get("NFR_VULN", "all").lower()
PATCHED_STYLE = os.environ.get("NFR_PATCHED_STYLE", "status").lower()

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
    "[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"
    "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Windows 2000 Server\"\r\n"
)
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "nfr:x:1000:1000:File Reporter agent:/opt/novell/nfr:/bin/sh\n"
)

if TARGET_OS == "linux":
    FILES = {"/etc/passwd": PASSWD}
    AGENT_DIR = "/opt/novell/filereporter/agent/fsf/ui"
elif TARGET_OS == "windows2000":
    FILES = {"c:/boot.ini": BOOT_INI, "c:/winnt/win.ini": WIN_INI}
    AGENT_DIR = "c:/program files/novell/file reporter/agent/fsf/ui"
else:
    FILES = {"c:/windows/win.ini": WIN_INI}
    AGENT_DIR = "c:/program files/novell/file reporter/agent/fsf/ui"

OK_HEAD = "<RESULT><VERSION>1</VERSION><STATUS>0</STATUS>"


def resolve(path, base):
    """Resolve `path` the way the OS would, relative to `base`."""
    if TARGET_OS == "linux":
        parts = path.split("/")
        absolute = path.startswith("/")
        drive, root = "", ""
    else:
        p = path.replace("\\", "/").lower()
        m = re.match(r"^([a-z]):", p)
        if m:
            drive, p, absolute = m.group(1) + ":", p[2:], True
        else:
            drive, absolute = "c:", p.startswith("/")
        parts = p.split("/")
    stack = [] if absolute else [x for x in (base.split("/")[1:] if TARGET_OS == "linux"
                                               else base[2:].split("/")) if x]
    for part in parts:
        if part in ("", "."):
            continue
        if part == "..":
            if stack:
                stack.pop()  # ".." above the root stays at the root
            continue
        stack.append(part)
    if TARGET_OS == "linux":
        return "/" + "/".join(stack)
    return drive + "/" + "/".join(stack)


def tag(record, name):
    m = re.search(r"<%s>(.*?)</%s>" % (name, name), record, re.S)
    return m.group(1) if m else None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, status, path=None):
        if PATCHED_STYLE == "echo" and path is not None:
            return self._send(200, "<RESULT><VERSION>1</VERSION><STATUS>%d</STATUS>"
                              "<MESSAGE>Access denied: %s</MESSAGE></RESULT>" % (status, path))
        return self._send(200, "<RESULT><VERSION>1</VERSION><STATUS>%d</STATUS></RESULT>" % status)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1")
        if self.path != "/FSF/CMD":
            return self._send(404, "Not found", "text/plain")
        sig, record = body[:32], body[32:]
        expected = hashlib.md5(("SRS" + record + "SERVER").encode("latin-1")).hexdigest()
        if sig.lower() != expected:
            return self._error(2)  # bad signature

        name = tag(record, "NAME")
        if name == "FSFUI" and tag(record, "UICMD") == "126":
            requested = tag(record, "FILE") or ""
            if not VULN_MODE or VULN not in ("all", "fsfui"):
                return self._error(5, requested)
            content = FILES.get(resolve(requested, AGENT_DIR))
            if content is None:
                return self._error(3)
            return self._send(200, OK_HEAD + "<CFILE><![CDATA[" + content + "]]></CFILE></RESULT>")

        if name == "SRS" and tag(record, "OPERATION") == "4" and tag(record, "CMD") == "103":
            requested = tag(record, "PATH") or ""
            if not VULN_MODE or VULN not in ("all", "srs"):
                return self._error(5, requested)
            content = FILES.get(resolve(requested, AGENT_DIR))
            if content is None:
                return self._error(3)
            return self._send(200, content, "application/octet-stream")

        return self._error(1)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
