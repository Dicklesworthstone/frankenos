#!/usr/bin/env python3
"""Record Linux stream socket answers for fos-uuabw and fos-kd6q3 as an unprivileged user.

Run python3 -IB scripts/probe_linux_connections.py on each Linux architecture
with only loopback up. Add --flags to record send and receive flags.
Use --readv for a short writable prefix followed by a read-only buffer.
Compare the output below the machine line byte for byte.
Each row starts with a fresh connection. The setup and each operation are
bounded, and the table is printed only if three independent passes agree.
"""

import ctypes
import errno
import mmap
import os
import select
import signal
import socket
import sys
import time
from contextlib import contextmanager
from threading import Event, Thread, get_ident


def _format_errno(code):
    return errno.errorcode.get(code, f"ERRNO_{code}")


def _errno_name(exc):
    if exc.errno is None:
        raise exc
    return _format_errno(exc.errno)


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
            return _format_errno(code) if code else "0"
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
        return _errno_name(exc)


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
def receive(sock, form, flags, buf=None):
    if buf is None:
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
        return _errno_name(exc)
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
        finished = Event()
        buf = bytearray(b".....")
        receiver = get_ident()
        errors = []

        def after_prefix():
            # Even under emulation the last two bytes must never get there
            # before the receive has started. A peek can return immediately.
            while not finished.wait(0.001) and buf[:3] != b"abc":
                pass
            try:
                if action == "complete":
                    peer.sendall(b"de")
                elif not finished.wait(0.05):
                    signal.pthread_kill(receiver, signal.SIGUSR1)
            except OSError as exc:
                errors.append(exc)

        old = signal.signal(signal.SIGUSR1, lambda *_: seen.append(True))
        sender = Thread(target=after_prefix)
        started = False
        signal.alarm(5)
        try:
            sender.start()
            started = True
            answer = receive(caller, form, flags, buf)
        finally:
            try:
                finished.set()
                if started:
                    sender.join()
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGUSR1, old)
        if errors:
            raise errors[0]
        if buf[:3] != b"abc":
            raise RuntimeError("blocking call returned before writing the prefix")
        caller.setblocking(False)
        # The combination with PEEK may return before the signal. Keep this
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
            answer = _errno_name(exc)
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


@contextmanager
def read_only(size):
    """Keep the caller's page readable. Let the system call discover the fault."""
    protect = ctypes.CDLL(None, use_errno=True).mprotect
    protect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
    protect.restype = ctypes.c_int
    with mmap.mmap(-1, mmap.PAGESIZE) as page:
        address = ctypes.addressof(ctypes.c_char.from_buffer(page))
        page[:size] = b"." * size
        if protect(address, len(page), mmap.PROT_READ):
            raise OSError(ctypes.get_errno(), "mprotect")
        with memoryview(page)[:size] as last:
            yield last


def copy_fault(family, state, form, flags):
    """One send. Only the first iovec can be written by recvmsg."""
    if (state, form) != ("fault", "recvmsg"):
        raise ValueError((state, form))
    with pair(family) as (caller, peer):
        peer.sendall(b"abcde")
        if caller.recv(5, socket.MSG_PEEK) != b"abcde":
            raise RuntimeError("missing bytes before fault")
        caller.setblocking(False)
        first = bytearray(b"..")
        with read_only(3) as last:
            try:
                n, control, result_flags, _ = caller.recvmsg_into([first, last], 0, flags)
            except OSError as exc:
                answer = _errno_name(exc)
            else:
                if control or result_flags:
                    raise RuntimeError("unexpected control data or flags")
                answer = str(n)
            result = f"{answer}/{(first + last).hex()}"
        return " ".join((result, ask(caller, "read/8"), ask(caller, "error")))


@contextmanager
def source(kind):
    if kind in ("tcp", "unix"):
        with pair(kind) as (caller, peer):
            peer.sendall(b"abcdefgh")
            if caller.recv(8, socket.MSG_PEEK) != b"abcdefgh":
                raise RuntimeError("short stream before readv")
            caller.setblocking(False)
            yield caller.fileno()
        return
    if kind in ("DGRAM", "SEQPACKET"):
        caller, peer = socket.socketpair(socket.AF_UNIX, getattr(socket, "SOCK_" + kind))
        with caller, peer:
            caller.setblocking(False)
            peer.setblocking(False)
            peer.sendall(b"abcdefgh")
            yield caller.fileno()
        return
    if kind == "eventfd":
        fd = os.eventfd(0x1234, os.EFD_NONBLOCK)
    elif kind == "timerfd":
        lib = ctypes.CDLL(None, use_errno=True)
        lib.timerfd_create.argtypes = (ctypes.c_int, ctypes.c_int)
        lib.timerfd_create.restype = ctypes.c_int
        lib.timerfd_settime.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)
        lib.timerfd_settime.restype = ctypes.c_int
        ctypes.set_errno(0)
        fd = lib.timerfd_create(time.CLOCK_MONOTONIC, os.O_NONBLOCK)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "timerfd_create")
    else:
        raise ValueError(kind)
    try:
        if kind == "timerfd":
            # One expiration after one nanosecond. No interval.
            spec = (ctypes.c_long * 4)(0, 0, 0, 1)
            ctypes.set_errno(0)
            if lib.timerfd_settime(fd, 0, spec, None):
                raise OSError(ctypes.get_errno(), "timerfd_settime")
            wait(fd, select.POLLIN)
        yield fd
    finally:
        os.close(fd)


def readv_table():
    for kind in ("tcp", "unix", "DGRAM", "SEQPACKET", "eventfd", "timerfd"):
        for size in (0, 2):
            with source(kind) as fd, read_only(8 - size) as last:
                first = bytearray(b"." * size)
                try:
                    answer = str(os.readv(fd, [first, last]))
                except OSError as exc:
                    answer = _errno_name(exc)
                try:
                    left = os.read(fd, 8).hex() or "eof"
                except OSError as exc:
                    left = _errno_name(exc)
                yield f"{kind} {size} {answer} {(first + last).hex()} {left}"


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
        yield from rows(family, "fault", ("recvmsg",),
                        ("plain", "PEEK", "TRUNC", "WAITALL", "PEEK+TRUNC"), copy_fault)
        for state in ("open", "shut"):
            yield from rows(family, state, ("send", "sendto", "sendmsg"), send_flags, writes)


def main():
    if sys.platform != "linux" or os.geteuid() == 0:
        sys.exit("run as an unprivileged Linux user")
    modes = {(): table, ("--flags",): flag_table, ("--readv",): readv_table}
    collect = modes.get(tuple(sys.argv[1:]))
    if collect is None:
        sys.exit("use probe_linux_connections.py [--flags|--readv]")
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
