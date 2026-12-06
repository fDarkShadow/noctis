#!/usr/bin/env python3
"""Minimal Drobo NAS NASd (Drobo Dashboard API) mock — TCP 5000 + 5001.

Consumer: drobo/drobo-nasd-unauthenticated-command.

Pure byte-string simulation, no subprocess/exec/eval.

  TCP 5000 (status): pushes an <ESATMUpdate> XML document on connect, carrying
                     <mESAID> and <mSerial> (both the device id).
  TCP 5001 (command): 16-byte frames "DRINETTM" | type | 01 00 00 | u32be len.
      type 07 handshake: body = ESAID padded to 16 | 4 x 00 | ESAID padded to
                         16 | NUL padding (220 bytes) → empty framed reply (87).
      type 0a command:   <TMCmd><CmdID>N</CmdID><ESAID>…</ESAID></TMCmd> + NUL
                         → framed reply (8a). CmdID 61 = system information.

Environment:
  DROBO_MODE=vuln     the handshake with the device's own ESAID is enough:
                      CmdID 61 returns Temperature/UpTime.
  DROBO_MODE=patched  NASd requires a real authentication: commands from a
                      handshake-only session get <Error>1</Error> and no data.
  DROBO_ESAID         device id (default drb131001a00527).
  DROBO_SERIAL       <mSerial> value (default: same as DROBO_ESAID).
  DROBO_AUTH_ID=serial  the handshake/command must carry <mSerial> instead of
                      <mESAID> (models where the two differ).
  DROBO_SERIAL_ONLY=1 the greeting carries <mSerial> only (no <mESAID>).

The command port only answers while a status (5000) connection is open, as on
the real device; the status connection stays open until the client closes it.
  DROBO_DELAY_MS      delay before the greeting and before each 5001 reply.
  DROBO_STATUS_PORT / DROBO_CMD_PORT  listen ports (default 5000 / 5001).
"""
import os
import socket
import struct
import threading
import time
import re

VULN = os.environ.get("DROBO_MODE", "patched") == "vuln"
ESAID = os.environ.get("DROBO_ESAID", "drb131001a00527")
SERIAL = os.environ.get("DROBO_SERIAL", ESAID)
AUTH_ID = SERIAL if os.environ.get("DROBO_AUTH_ID", "esaid") == "serial" else ESAID
STAT_LOCK = threading.Lock()
STAT_OPEN = [0]
SERIAL_ONLY = os.environ.get("DROBO_SERIAL_ONLY", "0") == "1"
DELAY = int(os.environ.get("DROBO_DELAY_MS", "0")) / 1000.0
STATUS_PORT = int(os.environ.get("DROBO_STATUS_PORT", "5000"))
CMD_PORT = int(os.environ.get("DROBO_CMD_PORT", "5001"))
MAGIC = b"DRINETTM"


def frame(ftype, body):
    return MAGIC + bytes([ftype, 1, 0, 0]) + struct.pack(">I", len(body)) + body


def greeting():
    id_tag = "" if SERIAL_ONLY else "<mESAID>%s</mESAID>" % ESAID
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        "<ESATMUpdate><mESAUpdateSignature>DRINASD</mESAUpdateSignature>"
        "<mESAUpdateVersion>1</mESAUpdateVersion>%s"
        "<mSerial>%s</mSerial><mName>Drobo5N</mName><mModel>Drobo 5N</mModel>"
        "<mVersion>3.5.13 [8.99.91806]</mVersion><mStatus>32768</mStatus>"
        "</ESATMUpdate>" % (id_tag, SERIAL)
    )
    return frame(0x0B, xml.encode() + b"\0")


def recv_frame(conn):
    hdr = b""
    while len(hdr) < 16:
        chunk = conn.recv(16 - len(hdr))
        if not chunk:
            return None, None
        hdr += chunk
    if hdr[:8] != MAGIC:
        return None, None
    (length,) = struct.unpack(">I", hdr[12:16])
    if length > 65536:
        return None, None
    body = b""
    while len(body) < length:
        chunk = conn.recv(length - len(body))
        if not chunk:
            return None, None
        body += chunk
    return hdr[8], body


def status_client(conn):
    with STAT_LOCK:
        STAT_OPEN[0] += 1
    try:
        if DELAY:
            time.sleep(DELAY)
        conn.sendall(greeting())
        conn.settimeout(60)
        while conn.recv(4096):
            pass
    except OSError:
        pass
    finally:
        with STAT_LOCK:
            STAT_OPEN[0] -= 1
        conn.close()


def cmd_client(conn):
    session = False
    try:
        while True:
            ftype, body = recv_frame(conn)
            if ftype is None:
                return
            if DELAY:
                time.sleep(DELAY)
            if ftype == 0x07:
                want = AUTH_ID.encode()[:16].ljust(16, b"\0")
                session = len(body) >= 36 and body[:16] == want and body[20:36] == want
                conn.sendall(frame(0x87, b""))
            elif ftype == 0x0A:
                xml = body.rstrip(b"\0").decode("latin-1")
                m = re.search(r"<CmdID>(\d+)</CmdID><ESAID>([^<]*)</ESAID>", xml)
                with STAT_LOCK:
                    stat_open = STAT_OPEN[0] > 0
                ok = VULN and session and stat_open and m is not None and m.group(2) == AUTH_ID
                if ok and m.group(1) == "61":
                    out = (
                        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                        "<TMSystemInfo><mESAID>%s</mESAID><Temperature>38</Temperature>"
                        "<UpTime>412377</UpTime><Error>0</Error></TMSystemInfo>" % ESAID
                    )
                else:
                    out = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Error>1</Error>'
                conn.sendall(frame(0x8A, out.encode() + b"\0"))
            else:
                return
    except OSError:
        pass
    finally:
        conn.close()


def listen(port, handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        conn.settimeout(15)
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=listen, args=(STATUS_PORT, status_client), daemon=True).start()
    listen(CMD_PORT, cmd_client)
