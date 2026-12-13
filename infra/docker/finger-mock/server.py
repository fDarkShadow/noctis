#!/usr/bin/env python3
"""Minimal finger mock.

FINGER_MODE:
  vuln     - returns a user listing for any query (general/finger-exposed)
  patched  - finger disabled: reads the query, sends nothing
  unused0  - SunOS/Solaris in.fingerd behaviour (CVE-1999-0197): the query "0"
             lists every never-logged-in account; other names are looked up
  fixed    - a finger daemon without the bug: "0" is an unknown login
  dumpall  - answers every query with the same account list (no CVE-1999-0197:
             the random-login control must rule it out)
  cfingerd - cfingerd 1.2.2 (CVE-1999-0259): the "search.<pattern>" query lists
             every matching account; a pattern matching nothing gets "No matches"
  cffixed  - cfingerd without the search listing: "search.**" is an unknown user
  rootinfo - GNU finger style lookup (CVE-1999-0612): a known login ("root", "admin")
             gets its account record, any other name is "no such user"
  cfdump   - answers every query with a "Username" account table (the random
             search pattern control must rule it out)
"""
import os, socket, threading
MODE = os.environ.get("FINGER_MODE", "patched")
VULN = MODE == "vuln"
PORT = int(os.environ.get("FINGER_PORT", "79"))
INFO = (b"Login: root       Name: root\r\n"
        b"Directory: /root    Shell: /bin/bash\r\n"
        b"Last login Tue Nov 18 09:12 on tty1\r\n"
        b"Login: admin      Name: admin\r\n"
        b"Directory: /home/admin   Shell: /bin/bash\r\n")
# Short-format listing as printed by SunOS/Solaris in.fingerd for "finger 0@host":
# "< .  .  .  . >" in the When column means "never logged in".
UNUSED = (b"Login       Name               TTY         Idle    When    Where\r\n"
          b"daemon          ???                         < .  .  .  . >\r\n"
          b"bin             ???                         < .  .  .  . >\r\n"
          b"sys             ???                         < .  .  .  . >\r\n"
          b"adm      Admin                              < .  .  .  . >\r\n"
          b"lp       Line Printer Admin                 < .  .  .  . >\r\n"
          b"uucp     uucp Admin                         < .  .  .  . >\r\n"
          b"nuucp    uucp Admin                         < .  .  .  . >\r\n"
          b"listen   Network Admin                      < .  .  .  . >\r\n"
          b"nobody   Nobody                             < .  .  .  . >\r\n"
          b"noaccess No Access User                     < .  .  .  . >\r\n"
          b"guest    Guest account                      < .  .  .  . >\r\n")

CFLIST = (b"Finger search results:\r\n"
          b"Username    Name                 Shell\r\n"
          b"root        root                 /bin/bash\r\n"
          b"daemon      daemon               /usr/sbin/nologin\r\n"
          b"admin       Administrator        /bin/bash\r\n")

def cf_reply(q):
    if MODE == "cfdump":
        return CFLIST
    if MODE == "cfingerd" and q.startswith(b"search."):
        return CFLIST if q[7:] in (b"**", b"*") else b"No matches found.\r\n"
    return b"finger: " + q + b": no such user.\r\n"

def reply_for(q):
    """Reply of the CVE-1999-0197 modes to query line q (bytes, CRLF stripped)."""
    if MODE == "dumpall":
        return UNUSED
    if q == b"":
        return b"No one logged on\r\n"
    if MODE == "unused0" and q == b"0":
        return UNUSED
    if MODE == "unused0":  # SunOS prints a stub entry for unknown logins
        return (b"Login name: " + q + b"\t\t\tIn real life: ???\r\n")
    return b"finger: " + q + b": no such user.\r\n"  # fixed

def lookup_reply(q):
    """rootinfo mode: per-user account record, unknown logins are rejected."""
    if q == b"root":
        return INFO.split(b"Login: admin")[0]
    if q == b"admin":
        return b"Login: admin      Name: admin\r\n" + INFO.split(b"Login: admin      Name: admin\r\n")[1]
    return b"finger: " + q + b": no such user.\r\n"

def handle(c):
    f = c.makefile("rb")
    try:
        c.settimeout(5)
        q = f.readline().strip()  # query line
        if VULN:
            c.sendall(INFO)
        elif MODE == "rootinfo":
            c.sendall(lookup_reply(q))
        elif MODE in ("cfingerd", "cffixed", "cfdump"):
            c.sendall(cf_reply(q))
        elif MODE in ("unused0", "fixed", "dumpall"):
            c.sendall(reply_for(q))
        # patched: finger disabled -> send nothing
    except OSError:
        pass
    finally:
        c.close()
def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT)); s.listen(16)
    while True:
        c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
if __name__ == "__main__":
    main()
