#!/usr/bin/env python3
"""Minimal Redis mock for the unauthenticated-access check.

vuln:    answers PING/INFO without auth (INFO returns redis_version ...).
patched: requirepass set -> every command returns "-NOAUTH Authentication required.".
Speaks just enough of the inline RESP protocol for the check.

EVAL (CVE-2022-0543, Debian Lua sandbox escape), in vuln (unauthenticated) mode only:
  REDIS_LUA_ESCAPE_LIB=<path>  -> simulates a Debian/Ubuntu build whose Lua `package`
      table is reachable: an EVAL that package.loadlib()s exactly <path> with
      "luaopen_io" and io.popen()s `echo <arg>` returns the shell output of the echo
      (empty `$()` collapsed, trailing newline) as a bulk reply. Any other lib path
      fails like a missing .so does on the real server.
  unset (default)              -> sandboxed Lua (upstream / fixed package): every EVAL
      touching `package` fails with "attempt to index global 'package' (a nil value)".
Only `echo` is simulated; nothing is ever executed.
"""
import os
import re
import socket
import threading

VULN = os.environ.get("REDIS_MODE", "patched") == "vuln"
PORT = int(os.environ.get("REDIS_PORT", "6379"))

# REDIS_VERSION overrides the version INFO reports (CVE-2016-8339 version check).
INFO_BODY = (
    "# Server\r\n"
    "redis_version:" + os.environ.get("REDIS_VERSION", "7.0.12") + "\r\n"
    "redis_mode:standalone\r\n"
    "os:Linux\r\n"
    "tcp_port:6379\r\n"
)
NOAUTH = b"-NOAUTH Authentication required.\r\n"
LUA_ESCAPE_LIB = os.environ.get("REDIS_LUA_ESCAPE_LIB", "")

LOADLIB_RE = re.compile(r'package\.loadlib\("([^"]*)",\s*"luaopen_io"\)')
POPEN_ECHO_RE = re.compile(r'io\.popen\("echo ([^"]*)",\s*"r"\)')


def eval_reply(cmd):
    """Reply to an inline EVAL — see the module docstring."""
    if "package" not in cmd:
        return b"+OK\r\n"
    if not LUA_ESCAPE_LIB:
        return (b"-ERR Error running script (call to f_0): @user_script:1: "
                b"user_script:1: attempt to index global 'package' (a nil value)\r\n")
    lib = LOADLIB_RE.search(cmd)
    if not lib or lib.group(1) != LUA_ESCAPE_LIB:
        return (b"-ERR Error running script (call to f_0): @user_script:1: "
                b"user_script:1: attempt to call local 'io_l' (a nil value)\r\n")
    echo = POPEN_ECHO_RE.search(cmd)
    if not echo:
        return b"$-1\r\n"
    # What /bin/sh would print for `echo <arg>`: the empty $() collapses.
    out = (echo.group(1).replace("$()", "") + "\n").encode()
    return f"${len(out)}\r\n".encode() + out + b"\r\n"


def handle(conn):
    f = conn.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            if not cmd:
                continue
            word = cmd.split()[0].upper()
            if not VULN:
                conn.sendall(NOAUTH)
                continue
            if word == "PING":
                conn.sendall(b"+PONG\r\n")
            elif word == "INFO":
                body = INFO_BODY.encode()
                conn.sendall(f"${len(body)}\r\n".encode() + body + b"\r\n")
            elif word == "EVAL":
                conn.sendall(eval_reply(cmd))
            elif word == "QUIT":
                conn.sendall(b"+OK\r\n")
                break
            else:
                conn.sendall(b"+OK\r\n")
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
