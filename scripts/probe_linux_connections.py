#!/usr/bin/env python3
"""Record Linux stream socket answers for fos-uuabw and fos-kd6q3 as an unprivileged user.

Run python3 -IB scripts/probe_linux_connections.py on each Linux architecture
with only loopback up. Add --flags to record send and receive flags.
Compare the output below the machine line byte for byte.
Each row starts with a fresh connection. The setup and each operation are
bounded, and the table is printed only if three independent passes agree.
"""

import errno
import os
import select
import signal
import socket
import sys
from contextlib import contextmanager
from threading import Timer


def wait(sock, event):
    watch = select.poll()
    watch.register(sock, event)
    result = watch.poll(5000)
    if not result or not result[0][1] & event:
        raise RuntimeError(f"setup expected {event:#x}, saw {result}")


@contextmanager
def pair(family):
    if family == "unix":
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with left, right:
            left.settimeout(5)
            right.settimeout(5)
            yield left, right
        return
    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as caller,
    ):
        listener.settimeout(5)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        caller.settimeout(5)
        caller.connect(listener.getsockname())
        wait(listener, select.POLLIN)
        if family == "pending":
            yield caller, listener
            return
        with listener.accept()[0] as peer:
            listener.close()
            peer.settimeout(5)
            yield caller, peer


def ask(sock, call):
    try:
        if call == "poll":
            watch = select.poll()
            watch.register(sock, select.POLLIN | select.POLLOUT | select.POLLRDHUP)
            ready = watch.poll(0)
            return hex(ready[0][1] if ready else 0)
        if call == "error":
            code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            return errno.errorcode[code] if code else "0"
        if call == "write":
            return str(os.write(sock.fileno(), b"z"))
        name, size = call.split("/")
        if name == "read":
            data = os.read(sock.fileno(), int(size))
        elif name == "recvfrom":
            data, _ = sock.recvfrom(int(size))
        else:
            raise ValueError(call)
        return data.hex() or "eof"
    except OSError as exc:
        return errno.errorcode[exc.errno]


def observe(family, ending, request, reply, calls):
    with pair(family) as (caller, peer):
        if request != "none":
            caller.sendall(b"xy")
            wait(peer, select.POLLIN)
            if request != "unread":
                take = b"x" if request == "partial" else b"xy"
                if peer.recv(len(take), socket.MSG_WAITALL) != take:
                    raise RuntimeError("short request")
        if reply == "abc":
            peer.sendall(b"abc")
            wait(caller, select.POLLIN)
        if ending == "close":
            peer.close()
        elif ending == "stop":
            peer.shutdown(socket.SHUT_RD)
        elif ending in ("both", "both-close"):
            peer.shutdown(socket.SHUT_RDWR)
            if ending == "both-close":
                peer.close()
        elif ending in ("half", "finish"):
            peer.shutdown(socket.SHUT_WR)
            if ending == "finish":
                peer.close()
        else:
            raise ValueError(ending)
        wait(caller, select.POLLRDHUP)
        caller.setblocking(False)
        answers = []
        for call in calls:
            result = ask(caller, call)
            answers.append(f"{call}={result}")
            # When the kernel took the write, give the peer that can no
            # longer receive a chance to answer before asking poll again.
            if call == "write" and result == "1" and family == "tcp" and ending != "half":
                wait(caller, select.POLLHUP)
        return " ".join([family, ending, request, reply, *answers])


def cases():
    for ending in ("close", "stop"):
        yield "pending", ending, "none", "none"
    for family in ("tcp", "unix"):
        for request in ("none", "drained", "partial", "unread"):
            yield family, "close", request, "abc"
        yield family, "close", "unread", "none"
        yield family, "half", "unread", "abc"
        yield family, "both", "unread", "abc"
        yield family, "both-close", "unread", "abc"
        yield family, "finish", "unread", "abc"


def table():
    for case in cases():
        for first, second in (("read", "recvfrom"), ("recvfrom", "read")):
            yield observe(*case, (
                "poll", first + "/1", "poll", second + "/8", "poll", first + "/8",
                "poll", second + "/8", "error", "error", "write",
            ))
        for what in ("error", "write"):
            yield observe(*case, (
                "poll", what, "poll", "error", "read/8", "recvfrom/8", "poll", "write",
            ))
        if case[-1] == "abc":
            yield observe(*case, (
                "poll", "read/1", "error", "poll", "recvfrom/8", "read/8", "error", "write",
            ))
            yield observe(*case, (
                "poll", "write", "read/1", "recvfrom/8", "read/8", "poll", "write", "error",
            ))


# Keep data returned by the call separate from its length. In particular,
# MSG_TRUNC can report a count without modifying a single caller byte.
def receive(sock, form, flags):
    buf = bytearray(b".....")
    result_flags = 0
    try:
        if form == "recv":
            n = sock.recv_into(buf, len(buf), flags)
        elif form == "recvfrom":
            n, _ = sock.recvfrom_into(buf, len(buf), flags)
        else:
            part = memoryview(buf)
            n, control, result_flags, _ = sock.recvmsg_into([part[:2], part[2:]], 0, flags)
            if control:
                raise RuntimeError("unexpected descriptor transfer")
    except OSError as exc:
        if buf != b".....":
            raise RuntimeError("error after a partial copy") from exc
        return errno.errorcode[exc.errno]
    result = f"{n}/{buf.hex()}"
    if result_flags:
        result += f"/{result_flags:#x}"
    return result


def incoming(caller, peer, state):
    if state in ("reset", "reset-data"):
        caller.sendall(b"unread")
        wait(peer, select.POLLIN)
    if state in ("some", "full", "fin-data", "reset-data"):
        peer.sendall(b"abcdefg" if state == "full" else b"abc")
        wait(caller, select.POLLIN)
    if state in ("reset", "reset-data"):
        peer.close()
        wait(caller, select.POLLRDHUP)
    if state in ("fin", "fin-data"):
        peer.shutdown(socket.SHUT_WR)
        wait(caller, select.POLLRDHUP)


def reads(family, state, form, flags):
    with pair(family) as (caller, peer):
        incoming(caller, peer, state)
        # With DONTWAIT only the call inhibits sleep. Making every file
        # nonblocking would leave a silently ignored flag undetectable.
        caller.setblocking(bool(flags & socket.MSG_DONTWAIT))
        signal.alarm(5)
        try:
            first = receive(caller, form, flags)
            second = receive(caller, form, flags)
        finally:
            signal.alarm(0)
        caller.setblocking(False)
        return " ".join((first, second, ask(caller, "read/8"), ask(caller, "error")))

def waited(family, action, form, flags):
    """Exercise a real blocking descriptor after the first three bytes arrive."""
    with pair(family) as (caller, peer):
        incoming(caller, peer, "some")
        caller.setblocking(True)
        seen = []

        def alarm(*_):
            if action != "signal" or seen:
                raise RuntimeError("blocked receive exceeded its deadline")
            seen.append(True)

        sender = None
        old = signal.signal(signal.SIGALRM, alarm)
        try:
            if action == "signal":
                signal.setitimer(signal.ITIMER_REAL, 0.05, 5)
            else:
                signal.alarm(5)
                sender = Timer(0.05, peer.sendall, args=(b"de",))
                sender.start()
            answer = receive(caller, form, flags)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)
            if sender is not None:
                sender.join()
        caller.setblocking(False)
        # The combination with PEEK may return before the alarm. Keep this
        # distinct from a partial result caused by an actual interruption.
        return " ".join((answer, ask(caller, "read/8"), ask(caller, "error"), f"signals={len(seen)}"))


def writes(family, state, form, flags):
    with pair(family) as (caller, peer):
        if state == "shut":
            caller.shutdown(socket.SHUT_WR)
            wait(peer, select.POLLRDHUP)
        caller.setblocking(False)
        seen = []
        old = signal.signal(signal.SIGPIPE, lambda *_: seen.append(True))
        try:
            if form == "sendmsg":
                answer = caller.sendmsg([b"x"], [], flags)
            elif form == "sendto":
                answer = caller.sendto(b"x", flags, peer.getsockname())
            else:
                answer = caller.send(b"x", flags)
        except OSError as exc:
            answer = errno.errorcode[exc.errno]
        finally:
            signal.signal(signal.SIGPIPE, old)
        delivery = "none"
        if answer == 1:
            # A second send flushes a corked TCP write. Ask which channel
            # was readable rather than assuming a successful OOB was urgent.
            caller.sendall(b".")
            wait(peer, select.POLLIN)
            poll = select.poll()
            poll.register(peer, select.POLLPRI)
            if poll.poll(0):
                delivery = "urgent/" + peer.recv(1, socket.MSG_OOB).hex()
            else:
                delivery = "data/" + peer.recv(1).hex()
            if peer.recv(1) != b".":
                raise RuntimeError("missing end of payload")
        elif state == "open":
            peer.setblocking(False)
            delivery = ask(peer, "read/8")
        return f"{answer} {delivery} {len(seen)}"


def flag_table():
    def rows(family, state, forms, switches, run):
        for switch in switches:
            flags = 0
            if switch != "plain":
                for flag in switch.split("+"):
                    flags |= getattr(socket, "MSG_" + flag)
            # Group identical answers only after trying every form on its own pair.
            by_answer = {}
            for form in forms:
                answer = run(family, state, form, flags)
                by_answer.setdefault(answer, []).append(form)
            for answer, group in by_answer.items():
                yield " ".join((family, state, ",".join(group), switch, answer))

    recv_forms = ("recv", "recvfrom", "recvmsg")
    recv_flags = ("plain", "CMSG_CLOEXEC", "DONTWAIT", "ERRQUEUE", "OOB", "PEEK", "TRUNC",
                  "WAITALL", "PEEK+WAITALL", "PEEK+DONTWAIT", "PEEK+TRUNC", "DONTWAIT+WAITALL",
                  "TRUNC+WAITALL")
    send_flags = ("plain", "CONFIRM", "DONTROUTE", "DONTWAIT", "EOR", "MORE", "NOSIGNAL", "OOB", "FASTOPEN")
    # The replay checks every single bit outside these four. Verify on
    # each Linux ABI that the extra send options are in that set.
    known = socket.MSG_OOB | socket.MSG_MORE | socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL
    for name in ("CONFIRM", "DONTROUTE", "EOR", "FASTOPEN"):
        option = int(getattr(socket, "MSG_" + name))
        if option <= 0 or option.bit_length() > 64 or option & (option - 1) or option & known:
            raise RuntimeError(f"send option outside the replay's coverage: {name}")
    for family in ("tcp", "unix"):
        for state in ("empty", "some", "full", "fin", "fin-data", "reset", "reset-data"):
            yield from rows(family, state, recv_forms, recv_flags, reads)
        for action in ("complete", "signal"):
            yield from rows(family, action, recv_forms, ("WAITALL", "PEEK+WAITALL"), waited)
        for state in ("open", "shut"):
            yield from rows(family, state, ("send", "sendto", "sendmsg"), send_flags, writes)


def main():
    if sys.platform != "linux" or os.geteuid() == 0:
        sys.exit("run as an unprivileged Linux user")
    if sys.argv[1:] not in ([], ["--flags"]):
        sys.exit("use probe_linux_connections.py [--flags]")
    collect = flag_table if sys.argv[1:] else table
    print("# Linux", os.uname().release, os.uname().machine, "uid", os.geteuid(), flush=True)
    rows = list(collect())
    for _ in range(2):
        for previous, current in zip(rows, collect(), strict=True):
            if previous != current:
                sys.exit(f"disagreement\n{previous}\n{current}")
    print(f"# {len(rows)} rows, each repeated on three separate connections")
    print("\n".join(rows))


if __name__ == "__main__":
    main()
