#!/usr/bin/env python3
"""Exchange 2000 SMTP mock for CVE-2003-0714 (MS03-046, XEXCH50 heap overflow).

Exchange 2000 (and 5.5) advertise the proprietary XEXCH50 verb in their EHLO
reply. Before MS03-046 the verb is honoured from any client, authenticated or
not: "XEXCH50 <size> 2" answers "354 Send binary data" and the server then
reads <size> raw bytes — the negative/oversized length handling of that read is
the heap overflow. MS03-046 (and Exchange 2003) only accept XEXCH50 from an
authenticated session and answer "504 Need to authenticate first".

vuln:        unpatched Exchange 2000 — 354 Send binary data to an
             unauthenticated session.
vuln_custom: same, with a customised greeting that does not name Microsoft
             (the SMTP virtual server's ConnectResponse) — must still be found.
patched:     Exchange 2000 with MS03-046 — 504 Need to authenticate first.
generic:     a non-Exchange MTA (Postfix) — no XEXCH50 in EHLO, verb unknown.
"""
import os
import socket
import threading

MODE = os.environ.get("EXCHANGE_MODE", "patched")
PORT = int(os.environ.get("SMTP_PORT", "25"))
HOST = "mail.noctis-mock"
EXCHANGE = MODE in ("vuln", "vuln_custom", "patched")
VULN = MODE in ("vuln", "vuln_custom")


def greeting():
    if MODE == "vuln_custom":
        return f"220 {HOST} ESMTP mail gateway ready\r\n"
    if EXCHANGE:
        return (f"220 {HOST} Microsoft ESMTP MAIL Service, Version: 5.0.2195.5329 "
                "ready at  Sat, 18 Oct 2003 00:00:00 +0000 \r\n")
    return f"220 {HOST} ESMTP Postfix (Debian/GNU)\r\n"


def ehlo(arg):
    if EXCHANGE:
        lines = [f"{HOST} Hello [127.0.0.1]", "TURN", "ATRN", "SIZE", "ETRN",
                 "PIPELINING", "DSN", "ENHANCEDSTATUSCODES", "8bitmime",
                 "BINARYMIME", "CHUNKING", "VRFY", "X-EXPS GSSAPI NTLM LOGIN",
                 "X-EXPS=LOGIN", "AUTH GSSAPI NTLM LOGIN", "AUTH=LOGIN",
                 "X-LINK2STATE", "XEXCH50", "OK"]
    else:
        lines = [HOST, "PIPELINING", "SIZE 10240000", "VRFY", "ETRN",
                 "ENHANCEDSTATUSCODES", "8BITMIME", "DSN", "SMTPUTF8", "CHUNKING"]
    out = "".join(f"250-{l}\r\n" for l in lines[:-1]) + f"250 {lines[-1]}\r\n"
    return out


def handle(conn):
    conn.sendall(greeting().encode())
    f = conn.makefile("rb")
    sender = None
    rcpts = 0
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").rstrip("\r\n")
            upper = cmd.upper()
            verb = upper.split(" ", 1)[0]
            if verb in ("EHLO", "HELO"):
                sender, rcpts = None, 0
                if verb == "EHLO":
                    conn.sendall(ehlo(cmd[5:]).encode())
                else:
                    conn.sendall(f"250 {HOST} Hello [127.0.0.1]\r\n".encode())
            elif upper.startswith("MAIL FROM:"):
                sender = cmd[10:].strip()
                rcpts = 0
                if EXCHANGE:
                    conn.sendall(f"250 2.1.0 {sender}....Sender OK\r\n".encode())
                else:
                    conn.sendall(b"250 2.1.0 Ok\r\n")
            elif upper.startswith("RCPT TO:"):
                if sender is None:
                    conn.sendall(b"503 5.5.2 Need mail command\r\n")
                    continue
                rcpts += 1
                addr = cmd[8:].strip()
                if EXCHANGE:
                    conn.sendall(f"250 2.1.5 {addr} \r\n".encode())
                else:
                    conn.sendall(b"250 2.1.5 Ok\r\n")
            elif verb == "XEXCH50" and EXCHANGE:
                parts = cmd.split()
                if not VULN:
                    conn.sendall(b"504 Need to authenticate first\r\n")
                elif sender is None or rcpts == 0:
                    conn.sendall(b"503 5.5.2 Need Rcpt command.\r\n")
                elif len(parts) != 3 or not parts[1].isdigit() or int(parts[1]) > 4096:
                    # The real bug lives here; the mock just refuses.
                    conn.sendall(b"501 5.5.4 Invalid arguments\r\n")
                else:
                    conn.sendall(b"354 Send binary data\r\n")
                    blob = f.read(int(parts[1]))
                    if len(blob) < int(parts[1]):
                        break
                    conn.sendall(b"250 2.0.0 XEXCH50 OK\r\n")
            elif verb == "RSET":
                sender, rcpts = None, 0
                conn.sendall(b"250 2.0.0 Resetting\r\n")
            elif verb == "NOOP":
                conn.sendall(b"250 2.0.0 OK\r\n")
            elif verb == "QUIT":
                conn.sendall(f"221 2.0.0 {HOST} Service closing transmission channel\r\n".encode())
                break
            elif EXCHANGE:
                conn.sendall(b"500 5.3.3 Unrecognized command\r\n")
            else:
                conn.sendall(b"502 5.5.2 Error: command not recognized\r\n")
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
