#!/usr/bin/env python3
"""Linksys WAP610N — unauthenticated root shell on TCP 1111.

The access point lets anyone who connects to TCP 1111 run `system <command>`
lines as root without logging in. The mock speaks the
same Telnet-style session; only lines starting with "system " are run: it proposes options (WILL ECHO, WILL SGA, DO TTYPE),
shows a "# " prompt and runs a tiny subset of a POSIX shell: `cmd1;cmd2`,
`echo` with $((a+b)) arithmetic expansion, and `id`.

WAP_MODE
  vuln     password-less shell (arithmetic + id) -> QoD 97.
  wait     same shell, but nothing is printed until the client has answered
           the Telnet negotiation (IAC WONT/DONT ...).
  slow     same shell, no prompt on connect and every answer ~2 s late
           (missed by the first reads, caught by the late read).
  noarith  minimal shell without arithmetic expansion: `echo` prints its
           argument as is, `id` works -> QoD 75 (id output only).
  patched  fixed firmware: the port asks for a login and refuses everything.
  latelogin  like patched, but "login:" only comes once the client has
           answered the Telnet options (standard telnetd behaviour). The
           command line must never be sent as a user name: each user name
           received is logged to stderr.
  echo     not this bug: a reflector that echoes each line back after a "# "
           prompt (must stay clean).
"""
import os
import re
import sys
import socket
import threading
import time

MODE = os.environ.get("WAP_MODE", "patched")
PORT = int(os.environ.get("TELNET_PORT", "1111"))

IAC, DONT, DO, WONT, WILL = 0xFF, 0xFE, 0xFD, 0xFC, 0xFB
NEGOTIATION = bytes([IAC, WILL, 1, IAC, WILL, 3, IAC, DO, 24])
ARITH = re.compile(r"\$\(\(\s*(-?\d+)\s*([-+*])\s*(-?\d+)\s*\)\)")
ID_OUT = b"uid=0(root) gid=0(root)\r\n"


def read_line(conn, state):
    """Read one command line; Telnet commands are consumed and noted."""
    buf = bytearray()
    while True:
        b = conn.recv(1)
        if not b:
            return None
        c = b[0]
        if c == IAC:
            rest = conn.recv(2)
            if len(rest) < 2:
                return None
            if rest[0] in (WONT, DONT, WILL, DO):
                state["answered"] = True
            continue
        if c in (0x0A, 0x0D):
            if not buf:
                continue
            break
        if c == 0x00:
            continue
        buf.append(c)
    return buf.decode("latin-1")


def wait_answer(conn):
    """Consume bytes until the client answers a Telnet option (WONT/DONT/...)."""
    while True:
        b = conn.recv(1)
        if not b:
            return False
        if b[0] == IAC:
            rest = conn.recv(2)
            if len(rest) < 2:
                return False
            if rest[0] in (WONT, DONT, WILL, DO):
                return True


def run(line, arith):
    out = b""
    if not line.startswith("system "):
        return b"unknown command\r\n"
    for cmd in line[len("system "):].split(";"):
        cmd = cmd.strip()
        if not cmd:
            continue
        if cmd == "id":
            out += ID_OUT
        elif cmd == "echo" or cmd.startswith("echo "):
            arg = cmd[5:]
            if arith:
                arg = ARITH.sub(
                    lambda m: str({"+": int(m.group(1)) + int(m.group(3)),
                                   "-": int(m.group(1)) - int(m.group(3)),
                                   "*": int(m.group(1)) * int(m.group(3))}[m.group(2)]),
                    arg)
            out += arg.encode("latin-1") + b"\r\n"
        else:
            out += b"sh: " + cmd.split()[0].encode("latin-1", "replace") + b": not found\r\n"
    return out


def shell(conn):
    state = {"answered": False}
    slow = MODE == "slow"
    conn.sendall(NEGOTIATION)
    if MODE == "wait":
        # Print nothing until the client has answered an option.
        if not wait_answer(conn):
            return
        conn.sendall(b"\r\n# ")
    elif not slow:
        conn.sendall(b"\r\n# ")
    while True:
        line = read_line(conn, state)
        if line is None:
            return
        if line.strip() in ("exit", "logout"):
            return
        out = run(line, arith=MODE != "noarith")
        if slow:
            time.sleep(2.0)
        conn.sendall(out + b"# ")


def login(conn):
    state = {"answered": False}
    conn.sendall(NEGOTIATION)
    if MODE == "latelogin" and not wait_answer(conn):
        return
    while True:
        conn.sendall(b"\r\nWAP610N login: ")
        user = read_line(conn, state)
        if user is None:
            return
        print("user name received: %r" % user, file=sys.stderr, flush=True)
        conn.sendall(b"Password: ")
        if read_line(conn, state) is None:
            return
        time.sleep(0.3)
        conn.sendall(b"\r\nLogin incorrect\r\n")


def echo(conn):
    state = {"answered": False}
    conn.sendall(b"\r\n# ")
    while True:
        line = read_line(conn, state)
        if line is None:
            return
        conn.sendall(line.encode("latin-1") + b"\r\n# ")


def handle(conn):
    try:
        if MODE in ("vuln", "wait", "slow", "noarith"):
            shell(conn)
        elif MODE == "echo":
            echo(conn)
        else:
            login(conn)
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
