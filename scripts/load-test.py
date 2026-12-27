#!/usr/bin/env python3
"""Send mail through a gateway and take it at the other end.

The gateway has to accept mail for the recipient's domain and deliver it to
--listen (domains.routes). Prints how fast it was, and fails when a message that
the gateway accepted does not arrive. Needs nothing but Python.

    scripts/load-test.py --smtp 192.0.2.1:25 --listen 0.0.0.0:2526 --count 2000
"""
import argparse
import base64
import os
import re
import socket
import statistics
import sys
import threading
import time


def address(text):
    host, port = text.rsplit(":", 1)
    return host, int(port)


def options():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--smtp", type=address, required=True, help="the gateway, host:port")
    p.add_argument("--listen", type=address, required=True, help="where it delivers to")
    p.add_argument("--rcpt", default="user@example.test")
    p.add_argument("--count", type=int, default=200)
    p.add_argument("--at-once", type=int, default=10, help="connections that send")
    p.add_argument("--size", type=int, default=20_000, help="bytes in a message")
    p.add_argument("--slow", type=float, default=0, help="seconds the receiver takes to answer")
    p.add_argument("--wait", type=float, default=600, help="seconds to wait for the last one")
    return p.parse_args()


def receive(conn, arrived, slow):
    """A mail server that takes everything."""
    with conn, conn.makefile("rwb") as f:
        def say(text):
            f.write(text.encode() + b"\r\n")
            f.flush()

        say("220 receiver")
        while line := f.readline():
            verb = line[:4].upper()
            if verb == b"DATA":
                say("354 go on")
                name = None
                while (line := f.readline()) not in (b".\r\n", b""):
                    if name is None and (found := re.match(rb"Subject: (load-\d+)", line)):
                        name = found[1].decode()
                time.sleep(slow)
                arrived[name] = time.monotonic()
                say("250 taken")
            elif verb == b"QUIT":
                say("221 bye")
                return
            else:
                say("250 fine")


def send(opt, name, body):
    """The gateway's last answer."""
    with socket.create_connection(opt.smtp, 60) as conn, conn.makefile("rwb") as f:
        def reply():
            while line := f.readline().decode():
                if line[3:4] != "-":
                    return line.strip()
            raise OSError("connection closed")

        reply()
        head = f"Subject: {name}\r\nFrom: load@outside.test\r\nTo: {opt.rcpt}\r\n"
        message = head.encode() + body + b"\r\n."
        for command in (
            b"EHLO load.outside.test",
            b"MAIL FROM:<load@outside.test>",
            b"RCPT TO:<" + opt.rcpt.encode() + b">",
            b"DATA",
            message,
        ):
            f.write(command + b"\r\n")
            f.flush()
            answer = reply()
            if answer[0] not in "23":
                break
        return answer


def main():
    opt = options()
    arrived, accepted, refused = {}, {}, []
    server = socket.create_server(opt.listen, backlog=512)

    def serve():
        while True:
            conn, _ = server.accept()
            threading.Thread(target=receive, args=(conn, arrived, opt.slow), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    data = base64.encodebytes(os.urandom(opt.size * 54 // 74)).replace(b"\n", b"\r\n")
    kind = b"MIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\n"
    body = kind + b"Content-Transfer-Encoding: base64\r\n\r\n" + data
    names = iter([f"load-{n}" for n in range(opt.count)])
    lock = threading.Lock()

    def work():
        while True:
            with lock:
                name = next(names, None)
            if name is None:
                return
            try:
                answer = send(opt, name, body)
            except OSError as err:
                answer = str(err)
            if answer.startswith("250"):
                accepted[name] = time.monotonic()
            else:
                refused.append(answer)

    start = time.monotonic()
    senders = [threading.Thread(target=work) for _ in range(opt.at_once)]
    for sender in senders:
        sender.start()
    for sender in senders:
        sender.join()
    sent = time.monotonic()
    while accepted.keys() - arrived.keys() and time.monotonic() - sent < opt.wait:
        time.sleep(0.1)
    end = time.monotonic()

    missing = accepted.keys() - arrived.keys()
    waits = sorted(arrived[name] - accepted[name] for name in accepted if name in arrived)
    print(f"{opt.count} messages of {opt.size} bytes, {opt.at_once} at once")
    print(f"accepted {len(accepted)} in {sent - start:.1f} s, {len(accepted) / (sent - start):.0f} a second")
    if waits:
        through = len(waits) / (end - start)
        print(f"delivered {len(waits)} in {end - start:.1f} s, {through:.0f} a second")
        print(f"a message waited {statistics.median(waits):.1f} s, at most {waits[-1]:.1f} s")
    if refused:
        print(f"refused {len(refused)}, for example: {refused[0]}")
    if missing:
        print(f"MISSING {len(missing)}: {sorted(missing)[:5]}")
    return 1 if missing or not accepted else 0


if __name__ == "__main__":
    sys.exit(main())
