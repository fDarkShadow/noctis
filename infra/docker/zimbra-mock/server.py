#!/usr/bin/env python3
"""Zimbra MTA (Postfix + postjournal) mock for CVE-2024-45519.

Both modes speak like Postfix on port 25: every recipient is accepted
("250 2.1.5 Ok") and the message is queued after DATA, exactly like a fixed
server, because the fix does not change SMTP acceptance. The difference is what
happens to the queued message:

- vuln: postjournal expands each recipient through a shell (popen), so a
  $(...) inside a quoted local part runs. The mock emulates the two commands
  the feed injects, curl / wget of an http URL, by making that GET itself a
  moment after the end-of-DATA reply (Postfix delivers asynchronously).
- patched: postjournal runs the lookup with execvp and rejects metacharacters,
  so nothing runs and no request is ever made.

Recipients are only expanded for a message that reached the end of DATA: a
session that quits after RCPT TO runs nothing in either mode.
"""
import os
import re
import socket
import threading
import time
import urllib.request

VULN_MODE = os.environ.get("ZIMBRA_MODE", "patched") == "vuln"

# <"local$(cmd)"@domain> — the injected shell command, ${IFS} as separator.
INJECT_RE = re.compile(rb'<"[^"]*\$\((.*?)\)[^"]*"@[^>]*>')
URL_RE = re.compile(rb"(https?://[^\s$)]+)")


def run_postjournal(recipients):
    """Emulate the vulnerable shell expansion of each recipient."""
    time.sleep(1.0)
    for rcpt in recipients:
        m = INJECT_RE.search(rcpt)
        if not m:
            continue
        cmd = m.group(1).replace(b"${IFS}", b" ")
        if not (cmd.startswith(b"curl ") or cmd.startswith(b"wget ")):
            continue
        url = URL_RE.search(cmd)
        if not url:
            continue
        try:
            urllib.request.urlopen(url.group(1).decode(), timeout=5).read()
        except Exception:
            pass


def handle_client(conn):
    try:
        conn.sendall(b"220 mail.zimbra.local ESMTP Postfix\r\n")
        buf = b""
        in_data = False
        recipients = []
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\r\n" in buf:
                line, buf = buf.split(b"\r\n", 1)
                if in_data:
                    if line == b".":
                        in_data = False
                        conn.sendall(b"250 2.0.0 Ok: queued as 4XYZ1234AB\r\n")
                        if VULN_MODE and recipients:
                            threading.Thread(target=run_postjournal,
                                             args=(list(recipients),),
                                             daemon=True).start()
                        recipients = []
                    continue
                line = line.strip()
                if not line:
                    continue
                cmd = line.upper()
                if cmd.startswith(b"EHLO"):
                    conn.sendall(b"250-mail.zimbra.local\r\n250-PIPELINING\r\n"
                                 b"250-SIZE 10240000\r\n250 8BITMIME\r\n")
                elif cmd.startswith(b"HELO"):
                    conn.sendall(b"250 mail.zimbra.local\r\n")
                elif cmd.startswith(b"MAIL FROM"):
                    recipients = []
                    conn.sendall(b"250 2.1.0 Ok\r\n")
                elif cmd.startswith(b"RCPT TO"):
                    recipients.append(line)
                    conn.sendall(b"250 2.1.5 Ok\r\n")
                elif cmd == b"DATA":
                    if recipients:
                        in_data = True
                        conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    else:
                        conn.sendall(b"554 5.5.1 Error: no valid recipients\r\n")
                elif cmd.startswith(b"QUIT"):
                    conn.sendall(b"221 2.0.0 Bye\r\n")
                    return
                elif cmd.startswith(b"RSET"):
                    recipients = []
                    conn.sendall(b"250 2.0.0 Ok\r\n")
                elif cmd.startswith(b"NOOP"):
                    conn.sendall(b"250 2.0.0 Ok\r\n")
                else:
                    conn.sendall(b"502 5.5.2 Error: command not recognized\r\n")
    except Exception:
        pass
    finally:
        conn.close()


def serve_smtp(port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    serve_smtp(int(os.environ.get("SMTP_PORT", "25")))
