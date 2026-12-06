#!/usr/bin/env python3
"""HP PageWide / OfficeJet Pro raw printing port (TCP 9100) — CVE-2017-2741.

Raw TCP mock of the PJL interpreter behind the printer's JetDirect port. A job
is a byte stream framed by the Universal Exit Language escape (ESC%-12345X);
each "@PJL ..." line is one command. Only FSUPLOAD (read a file of the PJL
file system) is modelled; any other @PJL line is ignored, like a printer that
has nothing to say.

The PJL volume "0:" maps to /hp/data, two levels below the Linux root, which is
why the public exploits write to 0:/../../rw/var/etc/profile.d/. Firmware
before 1708D resolves the name without confining it to the volume, so
"0:/../../etc/passwd" (and a volume-less "../../etc/passwd", resolved against
0:) reach /etc/passwd. The mock reads from a small fake file system and never
touches the container's disk.

Replies follow the PJL file-system format:
  success: @PJL FSUPLOAD FORMAT:BINARY NAME="<name>" OFFSET=0 SIZE=<n>\r\n<n bytes>\f
  error:   @PJL FSUPLOAD NAME="<name>"\r\nFILEERROR=<code>\r\n\f

PJL_MODE     vuln    -> names escape the volume through "../"
             patched -> 1708D+: a name that leaves the volume gets FILEERROR
             honeypot -> not a printer file system: every FSUPLOAD, whatever
                         the name, gets the same passwd content (true negative
                         for the feed's absent-file control)
PJL_NAMING   any (default: volume-less names resolve against 0:)
             volume   (only "0:/..." names are accepted; others get FILEERROR —
                       a printer the volume-less request alone would miss)
             relative (only volume-less names are accepted; "0:/..." gets
                       FILEERROR — exercises the feed's fallback request)
PJL_ECHO     patched only: echo every received byte back (a generic echo
             service — must not be reported)
PJL_SILENT   patched only: accept the job and never answer
PJL_PORT     listening port (default 9100)
"""
import os
import re
import socket
import threading

MODE = os.environ.get("PJL_MODE", "patched")
NAMING = os.environ.get("PJL_NAMING", "any")
ECHO = os.environ.get("PJL_ECHO", "") not in ("", "0", "false")
SILENT = os.environ.get("PJL_SILENT", "") not in ("", "0", "false")
PORT = int(os.environ.get("PJL_PORT", "9100"))

VOLUME_ROOT = ["hp", "data"]

PASSWD = (
    b"root:x:0:0:root:/root:/bin/sh\n"
    b"daemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
    b"bin:x:2:2:bin:/bin:/bin/false\n"
    b"sys:x:3:3:sys:/dev:/bin/false\n"
    b"www-data:x:33:33:www-data:/var/www:/bin/false\n"
    b"nobody:x:65534:65534:nobody:/nonexistent:/bin/false\n"
)
FILES = {
    "etc/passwd": PASSWD,
    "hp/data/webServer/config.xml": b"<config/>\n",
}

FSUPLOAD = re.compile(
    rb'@PJL\s+FSUPLOAD\b.*?NAME\s*=\s*"([^"]*)"(?:.*?OFFSET\s*=\s*(\d+))?(?:.*?SIZE\s*=\s*(\d+))?',
    re.I,
)


def resolve(name):
    """Return (path, escaped) for a PJL name; None when the name is refused."""
    m = re.match(r"^([0-2]):(.*)$", name)
    if m:
        if m.group(1) != "0" or NAMING == "relative":
            return None
        rest = m.group(2)
    elif NAMING == "volume":
        return None
    else:
        rest = name
    parts = list(VOLUME_ROOT)
    escaped = False
    for seg in rest.replace("\\", "/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if len(parts) <= len(VOLUME_ROOT):
                escaped = True
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts), escaped


def fsupload(line):
    m = FSUPLOAD.search(line)
    if not m:
        return b""
    raw = m.group(1)
    name = raw.decode("latin-1")
    offset = int(m.group(2) or 0)
    size = int(m.group(3) or 0)
    if MODE == "honeypot":
        res = ("etc/passwd", True)
    else:
        res = resolve(name)
    if res is not None:
        path, escaped = res
        if escaped and MODE not in ("vuln", "honeypot"):
            res = None  # 1708D+: the name must stay inside the volume
    data = FILES.get(res[0]) if res is not None else None
    if data is None:
        return b'@PJL FSUPLOAD NAME="' + raw + b'"\r\nFILEERROR=1\r\n\x0c'
    data = data[offset: offset + size] if size else data[offset:]
    head = '@PJL FSUPLOAD FORMAT:BINARY NAME="%s" OFFSET=%d SIZE=%d\r\n' % (name, offset, len(data))
    return head.encode("latin-1") + data + b"\x0c"


def handle(conn):
    try:
        conn.settimeout(15)
        buf = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            if MODE == "patched" and ECHO:
                conn.sendall(data)
                continue
            if MODE == "patched" and SILENT:
                continue
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.replace(b"\x1b%-12345X", b"").strip()
                if line.upper().startswith(b"@PJL FSUPLOAD"):
                    conn.sendall(fsupload(line))
    except OSError:
        pass
    finally:
        conn.close()


if __name__ == "__main__":
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()
