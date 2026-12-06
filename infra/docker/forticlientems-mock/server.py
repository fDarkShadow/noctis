#!/usr/bin/env python3
"""FortiClient EMS FcmDaemon (FCTID, TCP 8013 over TLS) mock for CVE-2023-48788.

One message per TLS connection, read up to its "-END\\r\\n\\r\\n" terminator:
  * PROBE    (X-FCCK-PROBE: ...)     → FCPROBERPLY: ...|EMSVER|<FCT_EMSVER>|...
  * REGISTER (X-FCCK-REGISTER:SYSINFO...) → the FCTUID "query" runs, then the
    daemon answers (FCT_REPLY=text, default) or closes (FCT_REPLY=close).

Vuln mode emulates the unescaped FCTUID in an MSSQL query: a quote followed by
a stacked  WAITFOR DELAY 'hh:mm:ss'  holds the answer that long. 7.2.x input is
upper-cased and cut at the first "=" (as on the real daemon); the register
layout must match the version (7.2.x SYSINFO|<b64>|, 7.0.x SYSINFO||<b64>) or
the message is refused before any query. Patched mode never waits.

Env: FORTICLIENTEMS_MODE vuln|patched, FCT_EMSVER (7 digits, default 7002002
vuln / 7002003 patched), FCT_REPLY text|close, FCT_ASYNC=1 (answer before the
query runs: the delay is not observable), FCT_TARPIT_MS (extra delay on every
register answer — a slow, non-vulnerable server), FCT_TARPIT_SEQ (per-register
extra delays in s, cycled — latency that varies), FCT_QUERIES (the FCTUID reaches
that many queries, so each WAITFOR runs that many times).
"""
import os
import re
import socketserver
import ssl
import threading
import time

from mocklib import CERT_FILE, KEY_FILE

VULN_MODE = os.environ.get("FORTICLIENTEMS_MODE", "patched") == "vuln"
EMSVER = os.environ.get("FCT_EMSVER", "7002002" if VULN_MODE else "7002003")
REPLY = os.environ.get("FCT_REPLY", "text")
ASYNC = os.environ.get("FCT_ASYNC", "0") == "1"
TARPIT_MS = int(os.environ.get("FCT_TARPIT_MS", "0"))
# Per-register extra delays in seconds, cycled ("0,6,0": only the 2nd register is slow).
TARPIT_SEQ = [float(x) for x in os.environ.get("FCT_TARPIT_SEQ", "").split(",") if x.strip()]
# Number of queries the FCTUID reaches during a registration (each one waits).
QUERIES = int(os.environ.get("FCT_QUERIES", "1"))
REGISTERS = [0]
LOCK = threading.Lock()
IS72 = int(EMSVER[2:4]) >= 2

WAITFOR = re.compile(r"^[^']*';\s*WAITFOR DELAY '(\d\d):(\d\d):(\d\d)'\s*;?\s*--", re.I)


def query_delay(fctuid):
    """Seconds the emulated FCTDas query takes for this FCTUID."""
    if not VULN_MODE:
        return 0  # parameterised query: the FCTUID is only data
    if IS72:
        fctuid = fctuid.upper().split("=", 1)[0]
    m = WAITFOR.match(fctuid)
    if not m:
        return 0
    h, mi, s = (int(x) for x in m.groups())
    return (h * 3600 + mi * 60 + s) * QUERIES


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(15)
        data = b""
        try:
            while b"-END\r\n\r\n" not in data and len(data) < 65536:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except (OSError, ssl.SSLError):
            return
        msg = data.decode("latin-1")
        m = re.match(r"MSG_HEADER: FCTUID=([^\n]*)\n", msg)
        if not m:
            return
        fctuid = m.group(1)

        if "X-FCCK-PROBE:" in msg:
            extra = "PROTO_VERSION|1.0.0|PERCON|1|" if IS72 else ""
            self._send(f"FCPROBERPLY: FGT|FCTEMS0000127184:ems.noctis.test|FEATURE_BITMAP|7|EMSVER|{EMSVER}|{extra}\r\n")
            return

        if "X-FCCK-REGISTER:" in msg:
            layout = r"X-FCCK-REGISTER: ?SYSINFO\|[A-Za-z0-9+/=]+\|\r\n" if IS72 \
                else r"X-FCCK-REGISTER: ?SYSINFO\|\|[A-Za-z0-9+/=]+\r\n"
            if not re.search(layout, msg):
                self._send("FCREGRPLY: ERROR|INVALID_SYSINFO|\r\n")
                return
            delay = query_delay(fctuid)
            if ASYNC:
                self._answer()
                time.sleep(delay)
                return
            with LOCK:
                n = REGISTERS[0]
                REGISTERS[0] += 1
            extra = TARPIT_SEQ[n % len(TARPIT_SEQ)] if TARPIT_SEQ else 0
            time.sleep(delay + TARPIT_MS / 1000.0 + extra)
            self._answer()

    def _answer(self):
        if REPLY == "close":
            return
        self._send("FCREGRPLY: OK|KA_INTERVAL|60|REG_INTERVAL|3600|\r\n")

    def _send(self, text):
        try:
            self.request.sendall(text.encode())
        except (OSError, ssl.SSLError):
            pass


class TLSServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler):
        super().__init__(addr, handler)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(CERT_FILE, KEY_FILE)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(10)
        try:
            return self.ctx.wrap_socket(sock, server_side=True), addr
        except (OSError, ssl.SSLError):
            sock.close()
            raise


if __name__ == "__main__":
    TLSServer(("0.0.0.0", int(os.environ.get("FCT_PORT", "8013"))), Handler).serve_forever()
