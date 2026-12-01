#!/usr/bin/env python3
"""Minimal Cisco Smart Install (SMI) mock.

Consumers: cisco-smart-install/CVE-2018-0171 (identify frame only) and
cisco-smart-install/smart-install-protocol-misuse (identify frame + the
config-backup command message).

Pure byte-string simulation of the SMI protocol on TCP 4786. No subprocess,
exec, eval or file I/O. The only outbound action is one HTTP GET, modelling
the switch running a `copy http://... null:` command (log4shell-mock model).

The feed sends the benign SMI identify frame (six 32-bit big-endian words,
first word 0x00000001). A genuine SMI-enabled device answers with the fixed
24-byte SMI identify response whose first word is 0x00000004.

vuln:    reply with the real SMI identify response -> Smart Install enabled.
patched: Smart Install disabled -> no SMI response (close the connection).

Config-backup command message (SIET get_config layout): a 40-byte header,
then three 336-byte NUL-padded ASCII command slots. In vuln mode the client
"runs" each slot; only `copy http://<host>:<port>/<path> null:` has an effect
here (one GET to that URL, response discarded). Anything else is ignored.
"""
import os
import re
import socket
import threading
import urllib.request

VULN = os.environ.get("SMI_MODE", "patched") == "vuln"
PORT = int(os.environ.get("SMI_PORT", "4786"))

# The standard SMI identify request the feed sends (for a sanity check only).
SMI_IDENTIFY_REQUEST = bytes.fromhex("000000010000000100000004000000080000000100000000")
# The SMI identify response a Smart Install enabled device returns.
SMI_IDENTIFY_RESPONSE = bytes.fromhex("000000040000000000000003000000080000000100000000")
# Config-backup command message: fixed 40-byte header + 3 x 336-byte slots.
SMI_COPY_HEADER = bytes.fromhex(
    "00000001000000010000000800000408000100140000000100000000fc99473786600000000303f4"
)
SMI_SLOT_LEN = 336
SMI_COPY_LEN = len(SMI_COPY_HEADER) + 3 * SMI_SLOT_LEN
# The only command the mock acts on: copy an http:// source to null:.
COPY_HTTP_NULL = re.compile(r"^copy (http://[A-Za-z0-9.\-]+:[0-9]{1,5}/[A-Za-z0-9\-]+) null:$")


def run_copy_commands(msg):
    """Run the copy-to-null commands of a complete config-backup message."""
    for i in range(3):
        start = len(SMI_COPY_HEADER) + i * SMI_SLOT_LEN
        slot = msg[start:start + SMI_SLOT_LEN].split(b"\x00", 1)[0]
        m = COPY_HTTP_NULL.match(slot.decode("ascii", "replace"))
        if m:
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()  # -> null:
            except Exception:
                pass


def recv_exact(conn, buf, n):
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def handle(conn):
    try:
        conn.settimeout(5)
        req = conn.recv(1024)
        if not req:
            return
        # Patched mode: Smart Install is off, nothing answers or runs.
        # Vuln mode, config-backup message (checked first: its header shares
        # its first 8 bytes with the identify request): run its copy commands.
        # Vuln mode, identify frame: answer with the SMI identify response.
        if VULN and req[:len(SMI_COPY_HEADER)] == SMI_COPY_HEADER:
            msg = recv_exact(conn, req, SMI_COPY_LEN)
            if len(msg) == SMI_COPY_LEN:
                run_copy_commands(msg)
        elif VULN and req[:8] == SMI_IDENTIFY_REQUEST[:8]:
            conn.sendall(SMI_IDENTIFY_RESPONSE)
    except OSError:  # malformed / truncated request: just close
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
