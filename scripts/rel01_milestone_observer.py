#!/usr/bin/env python3
"""Out-of-guest bounded milestone observer and post-processor for REL.01 `dev-linux` (`fos-55nt7`).

Distinguishes a guest that stopped making observable progress from one that wrote to the
virtio console while the serial watchdog (`watch_qemu_serial`) remained silent.

Constitutional & design invariants:
  - Strictly out-of-guest, independent evidence collection only: NEVER extends the serial-silence
    or absolute-cap watchdog, NEVER resets either clock, NEVER retries, NEVER adds guest
    heartbeats, NEVER modifies descriptor offsets (uses `os.pread`), and NEVER turns a failed or
    timed-out guest into a pass (`qualifies_deadline_pass=False`).
  - Single off switch: `FOS_REL01_MILESTONE_OBSERVER=0` (or `enabled=False`) disables collection
    completely without altering watchdog scheduling or admission.
  - Bounded prototype capture: at most 1,024 emitted observation records, at most 4,096 bytes per
    sample, bounded by the existing 120 s absolute ceiling. Unchanged polls are tracked in O(1)
    constant space (`prev_unchanged_poll`, `last_unchanged_poll`) and never consume the 1,024-
    record budget.
  - Decoding runs strictly off the timing path (post-processing captured samples).
  - Read-boundary invariance: comparing every byte at its absolute offset guarantees identical
    `handoff_offset`, `complete_lines`, `first_wrong_byte_offset`, and
    `last_matched_newline_offset` under any chunking of the same bound, ordered, gap-free payload.
  - Keeps contradictions (`contradiction`) and unresolved observations (`did-not-run`) strictly
    distinct; retains earliest mismatch and terminal divergence; never infers bytes across gaps,
    truncation, vanished files, or foreign attempts.

Usage:
    python3 -IB scripts/rel01_milestone_observer.py --unit -v
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any, Callable, Sequence

MAX_OBSERVATIONS = 1024
MAX_SAMPLE_BYTES = 4096
DEFAULT_CAP_NS = 120_000_000_000
OFF_SWITCH_ENV = "FOS_REL01_MILESTONE_OBSERVER"
VALID_ARCHES = frozenset({"x86_64", "aarch64"})
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")


def _strict_json_loads(raw: str | bytes) -> Any:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def observer_enabled_from_env(env: dict[str, str] | None = None) -> bool:
    """Single off switch for out-of-guest milestone collection."""
    mapping = os.environ if env is None else env
    raw = mapping.get(OFF_SWITCH_ENV, "1").strip().lower()
    return raw not in ("0", "false", "off", "no")


@dataclass(frozen=True)
class AttemptBinding:
    """Independent build and run identity binding for one `dev-linux` attempt."""

    tree: str
    efi_sha256: str
    program_sha256: str
    arch: str
    run: str
    attempt: str

    def validate(self) -> None:
        if not HEX40_RE.fullmatch(self.tree):
            raise ValueError(f"invalid tree digest: {self.tree!r}")
        if not HEX64_RE.fullmatch(self.efi_sha256):
            raise ValueError(f"invalid efi_sha256: {self.efi_sha256!r}")
        if not HEX64_RE.fullmatch(self.program_sha256):
            raise ValueError(f"invalid program_sha256: {self.program_sha256!r}")
        if self.arch not in VALID_ARCHES:
            raise ValueError(f"unsupported arch: {self.arch!r}")
        if not self.run or not TOKEN_RE.fullmatch(self.run):
            raise ValueError(f"invalid run id: {self.run!r}")
        if not self.attempt or not TOKEN_RE.fullmatch(self.attempt):
            raise ValueError(f"invalid attempt id: {self.attempt!r}")

    @property
    def expected_handoff(self) -> bytes:
        return f"FOS_CONSOLE:line arch={self.arch} attempt={self.attempt} ok\n".encode("ascii")

    def to_dict(self) -> dict[str, str]:
        return {
            "tree": self.tree,
            "efi_sha256": self.efi_sha256,
            "program_sha256": self.program_sha256,
            "arch": self.arch,
            "run": self.run,
            "attempt": self.attempt,
        }

    @property
    def binding_digest(self) -> str:
        payload = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class ConsoleSample:
    """One bounded emitted observation captured off the guest console file via `os.pread`."""

    seq: int
    offset: int
    data: bytes
    lower_ns: int | None
    upper_ns: int | None
    timestamp_available: bool
    watchdog_state: dict[str, Any]
    binding_digest: str
    guest_emission_ns: int | None = None

    def metadata_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "offset": self.offset,
            "length": len(self.data),
            "data_sha256": hashlib.sha256(self.data).hexdigest(),
            "observed_interval_ns": (
                [self.lower_ns, self.upper_ns] if self.timestamp_available else None
            ),
            "guest_emission_ns": self.guest_emission_ns,
            "timestamp_available": self.timestamp_available,
            "watchdog_state": dict(self.watchdog_state),
            "binding_digest": self.binding_digest,
        }


class ConsoleSampleRecorder:
    """Bounded sampler for the virtio-console file with O(1) space for unchanged polls.

    Only reads raw bounded chunks via `os.pread` during polling; performs zero milestone
    decoding on the timing path. Any observer I/O error records an unresolved status
    locally without ever raising into or altering `watch_qemu_serial`.
    """

    def __init__(
        self,
        console_path: Path,
        binding: AttemptBinding,
        *,
        enabled: bool | None = None,
        clock_ns: Callable[[], int] = time.monotonic_ns,
        max_observations: int = MAX_OBSERVATIONS,
        max_sample_bytes: int = MAX_SAMPLE_BYTES,
        cap_ns: int = DEFAULT_CAP_NS,
    ) -> None:
        binding.validate()
        if type(max_observations) is not int or not 1 <= max_observations <= MAX_OBSERVATIONS:
            raise ValueError(f"max_observations must be in 1..={MAX_OBSERVATIONS}")
        if type(max_sample_bytes) is not int or not 1 <= max_sample_bytes <= MAX_SAMPLE_BYTES:
            raise ValueError(f"max_sample_bytes must be in 1..={MAX_SAMPLE_BYTES}")
        if type(cap_ns) is not int or not 1 <= cap_ns <= DEFAULT_CAP_NS:
            raise ValueError(f"cap_ns must be in 1..={DEFAULT_CAP_NS}")
        self.console_path = Path(console_path)
        self.binding = binding
        self.enabled = observer_enabled_from_env() if enabled is None else bool(enabled)
        self._clock_ns = clock_ns
        self.max_observations = max_observations
        self.max_sample_bytes = max_sample_bytes
        self.cap_ns = cap_ns

        self._fd: int | None = None
        self._seen_file = False
        self._cursor = 0
        self._poll_seq = 0
        self._start_ns: int | None = None
        self._last_clock_ns: int | None = None
        self._last_verified_poll_ns: int | None = None

        self.records: list[ConsoleSample] = []
        self.unchanged_polls = 0
        self.prev_unchanged_poll: dict[str, Any] | None = None
        self.last_unchanged_poll: dict[str, Any] | None = None
        self.truncated = False
        self.file_vanished = False
        self.file_shrank = False
        self.clock_unordered = False
        self.capture_status = "disabled" if not self.enabled else "ok"
        self.capture_reason: str | None = "ObserverDisabledByOffSwitch" if not self.enabled else None
        self.terminal_watchdog_state: dict[str, Any] | None = None
        self.total_poll_overhead_ns = 0

    def _safe_clock(self) -> int | None:
        try:
            t = self._clock_ns()
        except Exception:
            t = None
        if type(t) is not int:
            self.clock_unordered = True
            if self.capture_status == "ok":
                self.capture_status = "did-not-run"
                self.capture_reason = "ClockUnavailable"
            return None
        if self._last_clock_ns is not None and t < self._last_clock_ns:
            self.clock_unordered = True
            if self.capture_status == "ok":
                self.capture_status = "did-not-run"
                self.capture_reason = "NonMonotonicClock"
            return None
        self._last_clock_ns = t
        if self._start_ns is None:
            self._start_ns = t
        return t

    def _close_fd(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def _record_unchanged(self, now_ns: int | None, watchdog_state: dict[str, Any]) -> None:
        self.unchanged_polls += 1
        self.prev_unchanged_poll = self.last_unchanged_poll
        self.last_unchanged_poll = {
            "poll_seq": self._poll_seq,
            "observed_ns": now_ns,
            "cursor": self._cursor,
            "watchdog_state": dict(watchdog_state),
        }
        if now_ns is not None and not self.clock_unordered:
            self._last_verified_poll_ns = now_ns

    def _past_ceiling(self, now: int) -> bool:
        if self._start_ns is not None and now - self._start_ns > self.cap_ns:
            self.truncated = True
            self.capture_status = "did-not-run"
            self.capture_reason = "AbsoluteCeilingExceeded"
            return True
        return False

    def _read_chunk(self) -> bytes | None:
        """Return bytes, an empty unchanged poll, or None after recording a capture loss."""
        # Re-stat the path to detect unlinking/vanishing even when an earlier fd was opened.
        try:
            st_path = os.stat(self.console_path)
        except FileNotFoundError:
            if self._seen_file:
                self.file_vanished = True
                self.capture_status = "did-not-run"
                self.capture_reason = "ConsoleFileVanished"
                self._close_fd()
                return None
            return b""
        except OSError:
            self.capture_status = "did-not-run"
            self.capture_reason = "ConsoleStatError"
            return None

        if not stat.S_ISREG(st_path.st_mode):
            self.capture_status = "did-not-run"
            self.capture_reason = "ConsoleNotRegular"
            return None
        if self._fd is None:
            try:
                self._fd = os.open(self.console_path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
                self._seen_file = True
            except FileNotFoundError:
                self.file_vanished = True
                self.capture_status = "did-not-run"
                self.capture_reason = "ConsoleFileVanished"
                return None
            except OSError:
                self.capture_status = "did-not-run"
                self.capture_reason = "ConsoleOpenError"
                return None
        # The path can change between the initial stat and open, even on the first poll.
        try:
            st_fd = os.fstat(self._fd)
        except OSError:
            self.capture_status = "did-not-run"
            self.capture_reason = "ConsoleStatError"
            self._close_fd()
            return None
        if (not stat.S_ISREG(st_fd.st_mode)
                or (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino)):
            self.file_vanished = True
            self.capture_status = "did-not-run"
            self.capture_reason = "ConsoleFileReplaced"
            self._close_fd()
            return None

        size = st_path.st_size
        if size < self._cursor or st_fd.st_size < size:
            self.file_shrank = True
            self.capture_status = "contradiction"
            self.capture_reason = "ConsoleFileShrankOrReordered"
            return None
        if size == self._cursor:
            return b""

        if len(self.records) >= self.max_observations:
            self.truncated = True
            self.capture_status = "did-not-run"
            self.capture_reason = "ObservationCapReached"
            return None

        to_read = min(size - self._cursor, self.max_sample_bytes)
        try:
            chunk = os.pread(self._fd, to_read, self._cursor)
        except OSError:
            self.capture_status = "did-not-run"
            self.capture_reason = "ConsoleReadError"
            return None
        if not chunk:
            self.capture_status = "did-not-run"
            self.capture_reason = "ConsoleReadIncomplete"
            return None
        return chunk

    def poll(self, watchdog_state: dict[str, Any]) -> None:
        """Observe at most one bounded chunk wholly within the capture interval."""
        if not self.enabled or self.capture_status != "ok":
            return
        t_enter = self._safe_clock()
        if t_enter is None or self._past_ceiling(t_enter):
            return
        self._poll_seq += 1

        # Measure file inspection whether it produced bytes, was idle, or failed.
        # These intervals do not measure the scheduling effect on a live guest.
        chunk = self._read_chunk()
        t_exit = self._safe_clock()
        if t_exit is None:
            return
        self.total_poll_overhead_ns += t_exit - t_enter
        if chunk is None or self._past_ceiling(t_exit):
            return
        if not chunk:
            # Growth could have raced the stat. The start is the conservative lower bound.
            self._record_unchanged(t_enter, watchdog_state)
            return

        lower = self._last_verified_poll_ns if self._last_verified_poll_ns is not None else t_enter
        if lower > t_exit:
            self.clock_unordered = True
            self.capture_status = "did-not-run"
            self.capture_reason = "NonMonotonicClock"
            return

        sample = ConsoleSample(
            seq=len(self.records) + 1,
            offset=self._cursor,
            data=chunk,
            lower_ns=lower,
            upper_ns=t_exit,
            timestamp_available=True,
            watchdog_state=dict(watchdog_state),
            binding_digest=self.binding.binding_digest,
            guest_emission_ns=None,
        )
        self.records.append(sample)
        self._cursor += len(chunk)
        self._last_verified_poll_ns = t_exit

    def finalize(self, terminal_watchdog_state: dict[str, Any], *, drain_remaining: bool = False) -> None:
        """Close the descriptor after QEMU exits and retain the terminal watchdog decision."""
        self.terminal_watchdog_state = dict(terminal_watchdog_state)
        if drain_remaining and self.enabled and self.capture_status == "ok":
            # Drain any bytes flushed right as QEMU exited, still bounded by max_observations.
            for _ in range(self.max_observations + 1):
                prev_cursor = self._cursor
                prev_status = self.capture_status
                self.poll(terminal_watchdog_state)
                if self.capture_status != prev_status or self._cursor == prev_cursor:
                    break
        self._close_fd()

    def capture_meta(self) -> dict[str, Any]:
        return {
            "observer_enabled": self.enabled,
            "capture_status": self.capture_status,
            "capture_reason": self.capture_reason,
            "captured_records": len(self.records),
            "max_observations": self.max_observations,
            "max_sample_bytes": self.max_sample_bytes,
            "cap_ns": self.cap_ns,
            "truncated": self.truncated,
            "file_vanished": self.file_vanished,
            "file_shrank": self.file_shrank,
            "clock_unordered": self.clock_unordered,
            "unchanged_polls": self.unchanged_polls,
            "prev_unchanged_poll": self.prev_unchanged_poll,
            "last_unchanged_poll": self.last_unchanged_poll,
            "terminal_watchdog_state": self.terminal_watchdog_state,
            "total_poll_overhead_ns": self.total_poll_overhead_ns,
        }


# One fixed-size write, well below POSIX PIPE_BUF. The reader can lose a
# snapshot but cannot apply backpressure to the process watching QEMU.
_TICK = struct.Struct("!dddd?Q")


def _collect(path: Path, binding: AttemptBinding) -> None:
    """Read only this attempt's private console. Return bytes over the private pipe only."""
    reader = ConsoleSampleRecorder(path, binding, enabled=True)
    ticks = 0
    while snapshot := sys.stdin.buffer.read(_TICK.size):
        if len(snapshot) != _TICK.size:
            raise ValueError("truncated watchdog tick")
        start, now, last, limit, quiet, size = _TICK.unpack(snapshot)
        if not all(math.isfinite(v) for v in (start, now, last, limit)):
            raise ValueError("non-finite watchdog tick timestamp")
        if ticks == 0:
            # A slow interpreter start must not buy a new 120-second interval.
            reader._start_ns = int(start * 1_000_000_000)
        ticks += 1
        reader.poll({"sample_ns": int(now * 1_000_000_000), "serial_bytes": size,
                     "last_growth_ns": int(last * 1_000_000_000), "limit_ns": int(limit * 1_000_000_000),
                     "limit_kind": "quiet" if quiet else "cap"})
    # EOF occurs only after the primary wait has stopped. Late bytes can
    # explain a final transcript, never an earlier milestone.
    reader.finalize({"phase": "after-stop"}, drain_remaining=bool(ticks))
    json.dump({"ticks": ticks, "meta": reader.capture_meta(),
               "records": [dict(vars(s), data=s.data.hex()) for s in reader.records]}, sys.stdout)


class LiveObserver:
    """An owned, interruptible file reader for exactly one REL.01 launch."""

    def __init__(self, path: Path, binding: AttemptBinding, *, reap_seconds: float = 5.0) -> None:
        binding.validate()
        self.binding = binding
        self.path = path
        self.reap_seconds = reap_seconds
        self.process: subprocess.Popen | None = None
        self.pipe: int | None = None
        self.decision_ns: int | None = None
        self.ticks = 0
        self.samples: list[ConsoleSample] = []
        self.meta: dict[str, Any] = {}
        self.loss: str | None = None

    def command(self) -> list[str]:
        return [sys.executable, "-IB", str(Path(__file__).resolve()), "--sample",
                str(self.path), json.dumps(self.binding.to_dict())]

    def __enter__(self) -> LiveObserver:
        try:
            self.process = subprocess.Popen(self.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=subprocess.DEVNULL)
            fd = self.process.stdin.fileno()
            os.set_blocking(fd, False)
            self.pipe = fd
        except (OSError, ValueError, subprocess.SubprocessError):
            self.loss = "ReaderUnavailable"
        return self

    def publish(self, start: float, now: float, last: float, limit: float, kind: str, size: int) -> None:
        if self.pipe is None or self.loss is not None:
            return
        try:
            if os.write(self.pipe, _TICK.pack(start, now, last, limit, kind == "quiet", size)) == _TICK.size:
                self.ticks += 1
                return
        except (OSError, struct.error, OverflowError):
            pass
        self.loss = "WatchdogSnapshotLost"

    def __exit__(self, *_exc) -> None:
        started = time.monotonic_ns()
        self.pipe = None
        try:
            if self.process is not None:
                with self.process as child:
                    try:
                        raw, _ = child.communicate(timeout=self.reap_seconds)
                    except subprocess.TimeoutExpired:
                        self.loss = "ReaderTimeout"
                        return
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
                    if child.returncode:
                        self.loss = "ReaderFailed"
                        return
                body = _strict_json_loads(raw)
                if not isinstance(body, dict):
                    self.loss = self.loss or "ReaderOutputUnavailable"
                    return
                records = body.get("records")
                meta_obj = body.get("meta")
                ticks_val = body.get("ticks")
                if (
                    not isinstance(records, list)
                    or not isinstance(meta_obj, dict)
                    or type(ticks_val) is not int
                    or len(records) > MAX_OBSERVATIONS
                    or ticks_val != self.ticks
                    or not self.ticks
                ):
                    self.loss = self.loss or "ReaderIncomplete"
                    return
                parsed_samples: list[ConsoleSample] = []
                for row in records:
                    if not isinstance(row, dict) or not isinstance(row.get("data"), str):
                        self.loss = self.loss or "ReaderOutputUnavailable"
                        return
                    parsed_samples.append(ConsoleSample(**dict(row, data=bytes.fromhex(row["data"]))))
                self.samples = parsed_samples
                self.meta = meta_obj
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            self.loss = self.loss or "ReaderOutputUnavailable"
        finally:
            if self.loss:
                self.meta.update(truncated=True, capture_status="did-not-run", capture_reason=self.loss)
            self.meta.update(teardown_ns=time.monotonic_ns() - started, ticks=self.ticks)


def _milestone_name(line_index: int, line_bytes: bytes) -> str:
    prefix = line_bytes.split(b":", 1)[0].decode("ascii", errors="replace").strip()
    if prefix and len(prefix) <= 32 and all(ch.isalnum() or ch in " _-" for ch in prefix):
        return prefix
    return f"line-{line_index}"


def decode_milestone_samples(
    binding: AttemptBinding,
    expected_output: bytes,
    samples: Sequence[ConsoleSample],
    *,
    capture_meta: dict[str, Any] | None = None,
    correlation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Post-process bounded console samples off the timing path with exact read-boundary invariance.

    For the same bound, ordered, gap-free payload, arbitrary chunk boundaries produce identical
    `handoff_offset`, `complete_lines`, `first_wrong_byte_offset`, and
    `last_matched_newline_offset`. Divergence is terminal.
    """
    binding.validate()
    contradictions: list[str] = []
    unresolved: list[str] = []
    if capture_meta is not None and not isinstance(capture_meta, dict):
        unresolved.append("InvalidCaptureMetadata")
        capture_meta = None
    meta = capture_meta or {}
    for field in ("observer_enabled", "file_shrank", "file_vanished", "truncated", "clock_unordered"):
        if field in meta and type(meta[field]) is not bool:
            unresolved.append(f"InvalidCaptureFlag:{field}")
    observer_enabled = meta.get("observer_enabled") is not False

    def counter(field: str, default: int) -> int | None:
        value = meta.get(field, default)
        if type(value) is int and value >= 0:
            return value
        unresolved.append(f"InvalidCaptureCount:{field}")
        return None

    if counter("captured_records", len(samples)) != len(samples):
        unresolved.append("CaptureCountMismatch")
    expected_handoff = binding.expected_handoff
    expected_binding_digest = binding.binding_digest

    # Precompute exact expected complete-line newline offsets (relative to program_start_offset).
    line_end_offsets: dict[int, tuple[int, str]] = {}
    cursor_exp = 0
    total_expected_lines = 0
    for idx, line in enumerate(expected_output.splitlines(keepends=True), start=1):
        cursor_exp += len(line)
        if line.endswith(b"\n"):
            total_expected_lines = idx
            line_end_offsets[cursor_exp - 1] = (idx, _milestone_name(idx, line))

    result: dict[str, Any] = {
        "schema": "fos.rel01.dev_linux_milestone_diagnosis.v1",
        "binding": binding.to_dict(),
        "binding_digest": expected_binding_digest,
        "observer_enabled": observer_enabled,
        "qualifies_deadline_pass": False,
        "extends_deadline": False,
        "resets_watchdog": False,
        "diagnosis_status": "disabled" if not observer_enabled else "did-not-run",
        "reason": "ObserverDisabledByOffSwitch" if not observer_enabled else None,
        "contradictions": [],
        "unresolved_reasons": [],
        "handoff_matched": False,
        "handoff_offset": None,
        "program_start_offset": None,
        "handoff_interval_ns": None,
        "handoff_watchdog_state": None,
        "expected_complete_lines": total_expected_lines,
        "complete_lines": 0,
        "last_matched_newline_offset": None,
        "matched_program_bytes": 0,
        "milestones": [],
        "diverged": False,
        "first_wrong_byte_offset": None,
        "abs_wrong_byte_offset": None,
        "expected_byte": None,
        "observed_byte": None,
        "last_verified_interval_ns": None,
        "last_verified_watchdog_state": None,
        "captured_records": len(samples),
        "truncated": meta.get("truncated") is True,
        "unchanged_polls": counter("unchanged_polls", 0),
        "prev_unchanged_poll": meta.get("prev_unchanged_poll"),
        "last_unchanged_poll": meta.get("last_unchanged_poll"),
        "terminal_watchdog_state": meta.get("terminal_watchdog_state"),
        "total_poll_overhead_ns": counter("total_poll_overhead_ns", 0),
        "correlation": None,
    }

    if not observer_enabled:
        return result

    if meta.get("file_shrank") is True:
        contradictions.append("ConsoleFileShrankOrReordered")
    if meta.get("truncated") is True:
        unresolved.append(str(meta.get("capture_reason") or "ObservationCapReached"))
    if meta.get("file_vanished") is True:
        unresolved.append(str(meta.get("capture_reason") or "ConsoleFileVanished"))
    if meta.get("clock_unordered") is True:
        unresolved.append(str(meta.get("capture_reason") or "NonMonotonicClock"))
    cap_status = meta.get("capture_status", "ok")
    cap_reason = meta.get("capture_reason")
    if cap_status == "contradiction":
        reason = str(cap_reason or "CaptureContradiction")
        if reason not in contradictions:
            contradictions.append(reason)
    elif cap_status != "ok":
        reason = str(cap_reason or "CaptureUnavailable")
        if reason not in unresolved:
            unresolved.append(reason)

    if len(samples) > MAX_OBSERVATIONS:
        unresolved.append("ObservationCapExceeded")
        result["truncated"] = True

    abs_cursor = 0
    prev_upper_ns: int | None = None

    # Byte-level state machine (100% read-boundary-invariant across any chunking).
    pre_tail = bytearray()  # rolling last 4 bytes for `FOS_` detection before handoff
    in_handoff = False
    handoff_start_abs: int | None = None
    handoff_pos = 0
    handoff_matched = False
    program_start_abs: int | None = None
    post_tail = bytearray()  # rolling last 12 bytes for duplicate `FOS_CONSOLE:` detection
    diverged = False
    stopped_on_gap = False

    def note_contradiction(code: str) -> None:
        if code not in contradictions:
            contradictions.append(code)

    def note_unresolved(code: str) -> None:
        if code not in unresolved:
            unresolved.append(code)

    for sample in samples[:MAX_OBSERVATIONS]:
        if sample.binding_digest != expected_binding_digest:
            note_contradiction("MixedBuildOrForeignSample")
            diverged = True
            break
        if type(sample.seq) is not int or sample.seq < 1:
            note_contradiction("InvalidSampleSeq")
            diverged = True
            break
        if not isinstance(sample.data, (bytes, bytearray)):
            note_contradiction("InvalidSampleData")
            diverged = True
            break
        if len(sample.data) > MAX_SAMPLE_BYTES:
            note_contradiction("SampleExceedsMaxBytes")
            diverged = True
            break
        if type(sample.offset) is not int or sample.offset < 0:
            note_contradiction("InvalidSampleOffset")
            diverged = True
            break
        if sample.offset < abs_cursor:
            note_contradiction("ReorderedOrOverlappingOffset")
            diverged = True
            break
        if sample.offset > abs_cursor:
            note_unresolved("OffsetGap")
            stopped_on_gap = True
            break

        if isinstance(sample.watchdog_state, dict):
            wd_state = dict(sample.watchdog_state)
        else:
            note_unresolved("InvalidWatchdogState")
            wd_state = {}

        # Validate per-attempt host monotonic interval.
        ts_ok = (
            sample.timestamp_available is True
            and type(sample.lower_ns) is int
            and type(sample.upper_ns) is int
        )
        if ts_ok:
            assert sample.lower_ns is not None and sample.upper_ns is not None
            if sample.lower_ns < 0 or sample.upper_ns < 0 or sample.lower_ns > sample.upper_ns:
                note_contradiction("InvertedSampleInterval")
                ts_ok = False
            elif prev_upper_ns is not None and sample.upper_ns < prev_upper_ns:
                note_contradiction("ReorderedSampleTimestamp")
                ts_ok = False
            else:
                prev_upper_ns = sample.upper_ns
                result["last_verified_interval_ns"] = [sample.lower_ns, sample.upper_ns]
                result["last_verified_watchdog_state"] = wd_state
        else:
            note_unresolved("TimestampUnavailable")

        interval = [sample.lower_ns, sample.upper_ns] if ts_ok else None

        for idx, b in enumerate(sample.data):
            abs_off = sample.offset + idx
            if not handoff_matched:
                if not in_handoff:
                    pre_tail.append(b)
                    if len(pre_tail) > 4:
                        del pre_tail[:-4]
                    if bytes(pre_tail) == b"FOS_":
                        in_handoff = True
                        handoff_start_abs = abs_off - 3
                        handoff_pos = 4
                else:
                    if b == expected_handoff[handoff_pos]:
                        handoff_pos += 1
                        if handoff_pos == len(expected_handoff):
                            handoff_matched = True
                            in_handoff = False
                            program_start_abs = abs_off + 1
                            result["handoff_matched"] = True
                            result["handoff_offset"] = handoff_start_abs
                            result["program_start_offset"] = program_start_abs
                            result["handoff_interval_ns"] = interval
                            result["handoff_watchdog_state"] = wd_state
                    else:
                        # Contradiction during handoff match: foreign console handoff or FOS_ leak.
                        in_handoff = False
                        diverged = True
                        result["diverged"] = True
                        if result["abs_wrong_byte_offset"] is None:
                            result["abs_wrong_byte_offset"] = abs_off
                            result["expected_byte"] = expected_handoff[handoff_pos]
                            result["observed_byte"] = b
                        if handoff_pos >= len(b"FOS_CONSOLE:"):
                            note_contradiction("ForeignConsoleHandoff")
                        else:
                            note_contradiction("UnexpectedFosMarkerBeforeHandoff")
                        break
            else:
                assert program_start_abs is not None
                # Always watch for a duplicate FOS_CONSOLE: handoff anywhere after handoff.
                post_tail.append(b)
                if len(post_tail) > 12:
                    del post_tail[:-12]
                if bytes(post_tail) == b"FOS_CONSOLE:":
                    note_contradiction("DuplicateConsoleHandoff")
                    diverged = True
                    result["diverged"] = True

                rel_off = abs_off - program_start_abs
                if not diverged:
                    if rel_off < len(expected_output) and b == expected_output[rel_off]:
                        result["matched_program_bytes"] = rel_off + 1
                        if rel_off in line_end_offsets:
                            line_num, name = line_end_offsets[rel_off]
                            result["complete_lines"] = line_num
                            result["last_matched_newline_offset"] = rel_off
                            result["milestones"].append(
                                {
                                    "line_index": line_num,
                                    "name": name,
                                    "end_offset": rel_off,
                                    "abs_end_offset": abs_off,
                                    "observed_interval_ns": interval,
                                    "guest_emission_ns": None,
                                    "timestamp_available": ts_ok,
                                    "watchdog_state": wd_state,
                                }
                            )
                    else:
                        diverged = True
                        result["diverged"] = True
                        result["first_wrong_byte_offset"] = rel_off
                        result["abs_wrong_byte_offset"] = abs_off
                        result["expected_byte"] = (
                            expected_output[rel_off] if rel_off < len(expected_output) else None
                        )
                        result["observed_byte"] = b
                        note_contradiction("ProgramOutputMismatch")
        abs_cursor = sample.offset + len(sample.data)
        if diverged and not handoff_matched:
            break

    if not handoff_matched and not contradictions:
        if in_handoff:
            note_unresolved("TruncatedConsoleHandoff")
        else:
            note_unresolved("MissingConsoleHandoff")

    # Correlate terminal result with process marker, serial audit, disk before/after, and TCP peer.
    if correlation is not None:
        if not isinstance(correlation, dict):
            note_unresolved("InvalidTerminalCorrelation")
            correlation = {}
        transcript_complete = (
            handoff_matched
            and not diverged
            and not stopped_on_gap
            and not result["truncated"]
            and expected_output.endswith(b"\n")
            and result["matched_program_bytes"] == len(expected_output)
            and result["complete_lines"] == total_expected_lines
        )
        corr_failures: list[str] = []
        unavailable: list[str] = []

        def checked_flag(name: str, reason: str) -> bool | None:
            value = correlation.get(name)
            if value is False:
                corr_failures.append(reason)
            elif value is not True:
                unavailable.append(f"MissingOrInvalidFlag:{name}")
                return None
            return value

        def checked_digest(name: str) -> str | None:
            value = correlation.get(name)
            if isinstance(value, str) and HEX64_RE.fullmatch(value):
                return value
            unavailable.append(f"MissingOrInvalidDigest:{name}")
            return None

        terminal_binding = checked_digest("binding_digest")
        if terminal_binding is not None and terminal_binding != expected_binding_digest:
            note_contradiction("ForeignTerminalEvidence")
        before = checked_digest("disk_before_sha256")
        after = checked_digest("disk_after_sha256")
        terminal_stop = correlation.get("terminal_stop")
        terminal_rc = correlation.get("terminal_returncode")
        if terminal_stop in ("deadline", "quiet", "cap", "flood"):
            corr_failures.append(f"watchdog_stop:{terminal_stop}")
        elif terminal_stop == "host":
            unavailable.append("HostStoppedQemu")
        elif terminal_stop != "exit":
            unavailable.append("MissingOrInvalidStop")
        elif type(terminal_rc) is not int or terminal_rc < 0:
            unavailable.append("MissingOrInvalidReturnCode")
        elif terminal_rc != 0:
            corr_failures.append("nonzero_exit")

        # An independently retained watchdog decision cannot be overruled
        # by an asserted clean exit in the post-processor inputs.
        watchdog = result["terminal_watchdog_state"]
        if watchdog is not None and terminal_stop == "exit":
            if not isinstance(watchdog, dict):
                unavailable.append("InvalidTerminalWatchdogState")
            elif watchdog.get("stop") in ("deadline", "quiet", "cap", "flood"):
                corr_failures.append("watchdog_stop:" + watchdog["stop"])
            elif watchdog.get("stop") not in (None, "exit"):
                unavailable.append("UnconfirmedWatchdogExit")
            elif "returncode" in watchdog:
                rc = watchdog["returncode"]
                if type(rc) is not int or rc < 0:
                    unavailable.append("UnconfirmedWatchdogExit")
                elif rc != 0:
                    corr_failures.append("nonzero_watchdog_exit")

        proc_ok = checked_flag("proc_marker_ok", "missing_or_failed_proc_marker")
        serial_ok = checked_flag("serial_audit_ok", "serial_audit_failed")
        disk_ok = checked_flag("disk_audit_ok", "disk_audit_failed")
        tcp_ok = checked_flag("tcp_peer_ok", "tcp_peer_failed")
        # A timed-out prefix can identify its last line. Only a complete
        # transcript presents a claim of completion to check here.
        if transcript_complete:
            if corr_failures:
                note_contradiction("TranscriptCompleteButTerminalCorrelationFailed")
            for reason in unavailable:
                note_unresolved(reason)
        result["correlation"] = {
            "binding_digest": terminal_binding,
            "transcript_complete": transcript_complete,
            "completed_transcript_alone_insufficient": True,
            "proc_marker_ok": proc_ok,
            "serial_audit_ok": serial_ok,
            "disk_audit_ok": disk_ok,
            "tcp_peer_ok": tcp_ok,
            "disk_before_sha256": before,
            "disk_after_sha256": after,
            "terminal_stop": terminal_stop,
            "terminal_returncode": terminal_rc,
            "correlation_failures": corr_failures,
            "correlation_unavailable": unavailable,
            "all_correlated_passed": transcript_complete and not (contradictions or unresolved),
        }

    result["contradictions"] = contradictions
    result["unresolved_reasons"] = unresolved

    # Strict verdict separation: contradictions ALWAYS outrank unresolved/truncation!
    if contradictions:
        result["diagnosis_status"] = "contradiction"
        result["reason"] = contradictions[0]
    elif unresolved:
        result["diagnosis_status"] = "did-not-run"
        result["reason"] = unresolved[0]
    else:
        result["diagnosis_status"] = "observed"
        result["reason"] = "ok"
    return result


class DevLinuxMilestoneObserverTests(unittest.TestCase):
    """Simulated-clock and adversarial negative controls for `fos-55nt7`."""

    def _binding(self, *, arch: str = "x86_64", attempt: str = "run1-x86_64-dev-linux") -> AttemptBinding:
        return AttemptBinding(
            tree="a" * 40,
            efi_sha256="1" * 64,
            program_sha256="2" * 64,
            arch=arch,
            run="rel01-test-run",
            attempt=attempt,
        )

    def _fixture_output(self) -> bytes:
        return (
            b"hello from std: ok\n"
            b"heap sum=134209536 monotonic=true\n"
            b"big: table=1 heap=0000000000000001 zero=true again=true\n"
            b"own file: [\"hello\"] magic=[127, 69, 76, 70] whole=true\n"
            b"tcp: \"ok\" slept=1\n"
            b"children: [(Some(7), true), (Some(7), true)]\n"
            b"naps: woke first=true\n"
            b"busy: woke first=true same=[true, true]\n"
        )

    def test_simulated_clock_unchanged_polls_o1_and_milestone_intervals(self) -> None:
        # 1,250 unchanged polls (> 1,024!) across a simulated 120 s run MUST NOT exhaust
        # the 1,024-record cap and MUST keep only prev/last unchanged poll in O(1) space.
        binding = self._binding()
        expected = self._fixture_output()
        lines = expected.splitlines(keepends=True)
        now = [1_000_000_000]

        def clock() -> int:
            now[0] += 100
            return now[0]

        with tempfile.TemporaryDirectory(prefix="fos-55nt7-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            con = Path(tmp) / "console.log"
            rec = ConsoleSampleRecorder(con, binding, enabled=True, clock_ns=clock)
            # 300 polls before file even exists.
            for i in range(300):
                now[0] += 50_000_000
                rec.poll({"stop": None, "serial_seen": 100, "serial_quiet_ns": i * 50_000_000})
            self.assertEqual(len(rec.records), 0)
            self.assertEqual(rec.unchanged_polls, 300)

            # Firmware preamble + exact handoff + 6 of 8 lines with 1,000 unchanged polls interspersed.
            with con.open("wb") as fh:
                fh.write(b"UEFI boot preamble\r\n" + binding.expected_handoff)
                fh.flush()
            now[0] += 10_000_000
            rec.poll({"stop": None, "serial_seen": 200})

            for idx in range(6):
                with con.open("ab") as fh:
                    fh.write(lines[idx])
                    fh.flush()
                now[0] += 1_000_000_000
                rec.poll({"stop": None, "serial_seen": 200, "serial_quiet_ns": (idx + 1) * 1_000_000_000})
                for _ in range(170):
                    now[0] += 50_000_000
                    rec.poll({"stop": None, "serial_seen": 200})
            rec.finalize({"stop": "quiet", "serial_seen": 200, "returncode": None})

            self.assertEqual(rec.capture_status, "ok")
            self.assertFalse(rec.truncated)
            self.assertGreater(rec.unchanged_polls, 1200)
            self.assertEqual(len(rec.records), 7)  # Only 7 emitted chunks charged!
            self.assertIsNotNone(rec.prev_unchanged_poll)
            self.assertIsNotNone(rec.last_unchanged_poll)

            diag = decode_milestone_samples(
                binding,
                expected,
                rec.records,
                capture_meta=rec.capture_meta(),
                correlation={
                    "proc_marker_ok": False,
                    "serial_audit_ok": False,
                    "disk_audit_ok": False,
                    "tcp_peer_ok": False,
                    "terminal_stop": "quiet",
                    "terminal_returncode": None,
                },
            )
            self.assertEqual(diag["diagnosis_status"], "observed")
            self.assertEqual(diag["complete_lines"], 6)
            self.assertEqual(len(diag["milestones"]), 6)
            self.assertFalse(diag["qualifies_deadline_pass"])
            self.assertFalse(diag["extends_deadline"])
            self.assertFalse(diag["resets_watchdog"])
            for m in diag["milestones"]:
                self.assertIsNone(m["guest_emission_ns"])
                lo, hi = m["observed_interval_ns"]
                self.assertLessEqual(lo, hi)

    def test_read_boundary_invariance_across_arbitrary_chunking_with_mid_chunk_error(self) -> None:
        # Same bound, ordered, gap-free payload with an error inside line 4 (after 3 complete lines):
        # changing read boundaries (1 byte, 3 bytes, 7 bytes, 19 bytes, 64 bytes, 4096 bytes,
        # and cutting directly through FOS_CONSOLE and through line 4's error) MUST yield the
        # exact same handoff_offset, complete_lines=3, first_wrong_byte_offset, and
        # last_matched_newline_offset.
        binding = self._binding()
        expected = self._fixture_output()
        lines = expected.splitlines(keepends=True)
        # Corrupt byte 5 of line 4 (0-indexed line 3), followed by valid lines 5..8 to prove
        # divergence stays terminal and later valid lines never advance complete_lines!
        bad_line4 = lines[3][:5] + b"X" + lines[3][6:]
        bad_program = b"".join(lines[:3]) + bad_line4 + b"".join(lines[4:])
        preamble = b"BdsDxe starting...\r\n"
        full_payload = preamble + binding.expected_handoff + bad_program

        expected_first_wrong = len(b"".join(lines[:3])) + 5
        expected_last_nl = len(b"".join(lines[:3])) - 1

        chunk_schedules = [
            [1] * len(full_payload),
            [3] * ((len(full_payload) + 2) // 3),
            [7] * ((len(full_payload) + 6) // 7),
            [19] * ((len(full_payload) + 18) // 19),
            [64] * ((len(full_payload) + 63) // 64),
            [len(full_payload)],
            # Adversarial cut right inside `FOS_`, right inside `FOS_CONSOLE`, and right before/after error byte.
            [len(preamble) + 2, 10, len(binding.expected_handoff) - 12 + len(b"".join(lines[:3])) + 5, 1, 4096],
        ]
        snapshots = []
        for sizes in chunk_schedules:
            samples: list[ConsoleSample] = []
            off = 0
            t = 1_000_000
            for sz in sizes:
                if off >= len(full_payload):
                    break
                piece = full_payload[off:off + sz]
                samples.append(
                    ConsoleSample(
                        seq=len(samples) + 1,
                        offset=off,
                        data=piece,
                        lower_ns=t,
                        upper_ns=t + 1000,
                        timestamp_available=True,
                        watchdog_state={"stop": None},
                        binding_digest=binding.binding_digest,
                    )
                )
                off += len(piece)
                t += 5000
            diag = decode_milestone_samples(binding, expected, samples)
            self.assertEqual(diag["diagnosis_status"], "contradiction")
            self.assertEqual(diag["reason"], "ProgramOutputMismatch")
            self.assertTrue(diag["diverged"])
            self.assertEqual(diag["handoff_offset"], len(preamble))
            self.assertEqual(diag["complete_lines"], 3)
            self.assertEqual(diag["first_wrong_byte_offset"], expected_first_wrong)
            self.assertEqual(diag["last_matched_newline_offset"], expected_last_nl)
            snapshots.append((
                diag["handoff_offset"],
                diag["complete_lines"],
                diag["first_wrong_byte_offset"],
                diag["last_matched_newline_offset"],
                diag["expected_byte"],
                diag["observed_byte"],
            ))
        self.assertEqual(len(set(snapshots)), 1)

    def test_terminal_correlation_requires_same_attempt_and_typed_evidence(self) -> None:
        binding = self._binding()
        expected = self._fixture_output()
        sample = ConsoleSample(1, 0, binding.expected_handoff + expected, 10, 20, True, {}, binding.binding_digest)
        flags = ("proc_marker_ok", "serial_audit_ok", "disk_audit_ok", "tcp_peer_ok")
        evidence = {
            **dict.fromkeys(flags, True),
            "binding_digest": binding.binding_digest,
            "disk_before_sha256": "a" * 64,
            "disk_after_sha256": "b" * 64,
            "terminal_stop": "exit",
            "terminal_returncode": 0,
        }

        def check(row: dict[str, Any], status: str, *, passed: bool = False,
                  meta: dict[str, Any] | None = None) -> None:
            diag = decode_milestone_samples(binding, expected, [sample], correlation=row, capture_meta=meta)
            self.assertIs(diag["qualifies_deadline_pass"], False)
            self.assertIs(diag["extends_deadline"], False)
            self.assertIs(diag["resets_watchdog"], False)
            self.assertEqual(diag["complete_lines"], 8)
            self.assertIs(diag["correlation"]["all_correlated_passed"], passed)
            self.assertEqual(diag["diagnosis_status"], status)

        check(evidence, "observed", passed=True)
        for field in evidence:
            with self.subTest(absent=field):
                check({k: v for k, v in evidence.items() if k != field}, "did-not-run")
        for field in flags:
            with self.subTest(failed=field):
                check(evidence | {field: False}, "contradiction")
            for value in ("false", 1, None, [], {"ok": True}):
                with self.subTest(field=field, value=value):
                    check(evidence | {field: value}, "did-not-run")
        for field in ("disk_before_sha256", "disk_after_sha256", "binding_digest"):
            with self.subTest(malformed=field):
                check(evidence | {field: "x" * 64}, "did-not-run")
        foreign = self._binding(attempt="run2-x86_64-dev-linux")
        with self.subTest(attempt=foreign.attempt):
            check(evidence | {"binding_digest": foreign.binding_digest}, "contradiction")
        for rc in (False, 0.0, "0", None, -9):
            with self.subTest(returncode=rc):
                check(evidence | {"terminal_returncode": rc}, "did-not-run")
        with self.subTest(returncode=1):
            check(evidence | {"terminal_returncode": 1}, "contradiction")
        for stop in ("host", "unknown", None):
            with self.subTest(unobserved=stop):
                check(evidence | {"terminal_stop": stop}, "did-not-run")
        for stop in ("deadline", "quiet", "cap", "flood"):
            with self.subTest(stop=stop):
                check(evidence | {"terminal_stop": stop, "terminal_returncode": None}, "contradiction")
                check(evidence, "contradiction", meta={"terminal_watchdog_state": {"stop": stop}})
        with self.subTest(missing_and_failed=True):
            check(evidence | {"proc_marker_ok": False, "disk_audit_ok": None}, "contradiction")
        for meta in (
            {"file_shrank": True}, {"terminal_watchdog_state": {"returncode": 1}},
            {"capture_status": "contradiction"},
        ):
            with self.subTest(meta=meta):
                check(evidence, "contradiction", meta=meta)
        for meta in (
            {"clock_unordered": True}, {"file_vanished": True},
            {"capture_status": "did-not-run"}, {"capture_status": "unknown"},
            {"observer_enabled": "false"}, {"captured_records": 2}, {"unchanged_polls": []},
            {"total_poll_overhead_ns": False}, {"terminal_watchdog_state": {"returncode": False}},
            {"terminal_watchdog_state": {"stop": "host"}}, {"truncated": True},
        ):
            with self.subTest(meta=meta):
                check(evidence, "did-not-run", meta=meta)
        for available, lo, hi in (("false", 1, 2), (True, False, 2), (True, 1, []), (False, None, None)):
            with self.subTest(available=available, lower=lo, upper=hi):
                mistimed = ConsoleSample(1, 0, sample.data, lo, hi, available, {}, binding.binding_digest)
                diag = decode_milestone_samples(binding, expected, [mistimed], correlation=evidence)
                self.assertEqual(diag["diagnosis_status"], "did-not-run")
                self.assertIsNone(diag["last_verified_interval_ns"])
                self.assertIs(diag["correlation"]["all_correlated_passed"], False)
        for malformed in ("bad", [], True):
            with self.subTest(malformed=malformed):
                diag = decode_milestone_samples(binding, expected, [sample], correlation=malformed)
                self.assertEqual(diag["diagnosis_status"], "did-not-run")
                self.assertIs(diag["correlation"]["all_correlated_passed"], False)

    def test_negative_controls_foreign_duplicate_partial_gap_truncation_vanish_clock_and_off_switch(self) -> None:
        binding = self._binding()
        expected = self._fixture_output()
        lines = expected.splitlines(keepends=True)

        def make_sample(off: int, data: bytes, lo: int | None = 10, hi: int | None = 20,
                        *, bd: str | None = None, ts_ok: bool = True) -> ConsoleSample:
            return ConsoleSample(
                seq=1, offset=off, data=data, lower_ns=lo, upper_ns=hi,
                timestamp_available=ts_ok, watchdog_state={"stop": None},
                binding_digest=bd or binding.binding_digest,
            )

        # 1. Partial line or arbitrary newline BEFORE handoff never advances count!
        d_pre = decode_milestone_samples(binding, expected, [make_sample(0, b"\n\nhello from std: ok\n")])
        self.assertEqual(d_pre["diagnosis_status"], "did-not-run")
        self.assertEqual(d_pre["reason"], "MissingConsoleHandoff")
        self.assertEqual(d_pre["complete_lines"], 0)

        # 2. Partial line AFTER handoff (missing trailing \n) never advances count!
        d_part = decode_milestone_samples(
            binding, expected, [make_sample(0, binding.expected_handoff + lines[0][:-1])]
        )
        self.assertEqual(d_part["diagnosis_status"], "observed")
        self.assertEqual(d_part["complete_lines"], 0)

        # 3. Repeated prefix (line 1 repeated instead of line 2) -> terminal contradiction at line 2!
        # `hello ...` vs `heap ...` share the 2-byte prefix `he`, so first mismatch is at len(lines[0]) + 2.
        d_rep = decode_milestone_samples(
            binding, expected, [make_sample(0, binding.expected_handoff + lines[0] + lines[0])]
        )
        self.assertEqual(d_rep["diagnosis_status"], "contradiction")
        self.assertEqual(d_rep["complete_lines"], 1)
        self.assertEqual(d_rep["first_wrong_byte_offset"], len(lines[0]) + 2)

        # 4. Foreign FOS_CONSOLE handoff (different attempt/arch) -> contradiction!
        foreign_ho = self._binding(attempt="other-attempt").expected_handoff
        d_for = decode_milestone_samples(binding, expected, [make_sample(0, foreign_ho + expected)])
        self.assertEqual(d_for["diagnosis_status"], "contradiction")
        self.assertEqual(d_for["reason"], "ForeignConsoleHandoff")
        self.assertEqual(d_for["complete_lines"], 0)

        # 5. Duplicate FOS_CONSOLE handoff -> contradiction!
        d_dup = decode_milestone_samples(
            binding, expected, [make_sample(0, binding.expected_handoff + lines[0] + binding.expected_handoff)]
        )
        self.assertEqual(d_dup["diagnosis_status"], "contradiction")
        self.assertIn("DuplicateConsoleHandoff", d_dup["contradictions"])

        # 6. Mixed-build / foreign binding digest -> contradiction!
        other_bd = self._binding(arch="aarch64").binding_digest
        d_mix = decode_milestone_samples(
            binding, expected, [make_sample(0, binding.expected_handoff + expected, bd=other_bd)]
        )
        self.assertEqual(d_mix["diagnosis_status"], "contradiction")
        self.assertEqual(d_mix["reason"], "MixedBuildOrForeignSample")
        self.assertEqual(d_mix["complete_lines"], 0)

        # 7. Reordered timestamps -> contradiction; unavailable timestamp -> did-not-run!
        s1 = make_sample(0, binding.expected_handoff, lo=100, hi=200)
        s2 = make_sample(len(binding.expected_handoff), lines[0], lo=50, hi=150)
        d_rts = decode_milestone_samples(binding, expected, [s1, s2])
        self.assertEqual(d_rts["diagnosis_status"], "contradiction")
        self.assertIn("ReorderedSampleTimestamp", d_rts["contradictions"])

        d_nts = decode_milestone_samples(
            binding, expected, [make_sample(0, binding.expected_handoff + lines[0], lo=None, hi=None, ts_ok=False)]
        )
        self.assertEqual(d_nts["diagnosis_status"], "did-not-run")
        self.assertIn("TimestampUnavailable", d_nts["unresolved_reasons"])

        # 8. Offset gap -> did-not-run (no inferred bytes after gap); overlap -> contradiction!
        s_gap = make_sample(len(binding.expected_handoff) + 10, lines[1], lo=300, hi=400)
        d_gap = decode_milestone_samples(binding, expected, [s1, s_gap])
        self.assertEqual(d_gap["diagnosis_status"], "did-not-run")
        self.assertIn("OffsetGap", d_gap["unresolved_reasons"])
        self.assertEqual(d_gap["complete_lines"], 0)

        s_ov = make_sample(len(binding.expected_handoff) - 1, lines[0], lo=300, hi=400)
        d_ov = decode_milestone_samples(binding, expected, [s1, s_ov])
        self.assertEqual(d_ov["diagnosis_status"], "contradiction")
        self.assertIn("ReorderedOrOverlappingOffset", d_ov["contradictions"])

        # 9. Completed transcript alone is NEVER sufficient when correlation fails!
        d_corr = decode_milestone_samples(
            binding,
            expected,
            [make_sample(0, binding.expected_handoff + expected)],
            correlation={
                "proc_marker_ok": False,
                "serial_audit_ok": True,
                "disk_audit_ok": True,
                "tcp_peer_ok": True,
                "terminal_stop": "quiet",
                "terminal_returncode": None,
            },
        )
        self.assertEqual(d_corr["diagnosis_status"], "contradiction")
        self.assertIn("TranscriptCompleteButTerminalCorrelationFailed", d_corr["contradictions"])
        self.assertFalse(d_corr["correlation"]["all_correlated_passed"])
        self.assertTrue(d_corr["correlation"]["completed_transcript_alone_insufficient"])

        # 10. File vanishes mid-run, non-monotonic clock, 1,024-record cap, and off switch.
        with tempfile.TemporaryDirectory(prefix="fos-55nt7-neg-", dir=os.getenv("BIG_SCRATCH") or None) as tmp:
            con = Path(tmp) / "vanish.log"
            t = [1000]
            rec_v = ConsoleSampleRecorder(con, binding, enabled=True, clock_ns=lambda: t[0])
            con.write_bytes(binding.expected_handoff + lines[0])
            t[0] = 2000
            rec_v.poll({"stop": None})
            con.unlink()
            t[0] = 3000
            rec_v.poll({"stop": None})
            rec_v.finalize({"stop": "quiet"})
            self.assertTrue(rec_v.file_vanished)
            dv = decode_milestone_samples(binding, expected, rec_v.records, capture_meta=rec_v.capture_meta())
            self.assertEqual(dv["diagnosis_status"], "did-not-run")
            self.assertEqual(dv["reason"], "ConsoleFileVanished")
            self.assertEqual(dv["complete_lines"], 1)  # Earlier verified milestone preserved!

            # 1,024-record cap: write 1,030 single-byte increments -> capped at 1,024 with truncated=True!
            con_cap = Path(tmp) / "cap.log"
            con_cap.write_bytes(b"")
            t_cap = [1000]
            rec_cap = ConsoleSampleRecorder(con_cap, binding, enabled=True, clock_ns=lambda: t_cap[0])
            with con_cap.open("ab") as fh:
                for i in range(MAX_OBSERVATIONS + 6):
                    fh.write(b"a")
                    fh.flush()
                    t_cap[0] += 1000
                    rec_cap.poll({"stop": None})
            rec_cap.finalize({"stop": "cap"})
            self.assertEqual(len(rec_cap.records), MAX_OBSERVATIONS)
            self.assertTrue(rec_cap.truncated)
            self.assertEqual(rec_cap.capture_status, "did-not-run")
            self.assertEqual(rec_cap.capture_reason, "ObservationCapReached")

            # Off switch completely disables observation.
            self.assertFalse(observer_enabled_from_env({OFF_SWITCH_ENV: "0"}))
            self.assertTrue(observer_enabled_from_env({}))
            rec_off = ConsoleSampleRecorder(con_cap, binding, enabled=False, clock_ns=lambda: 1000)
            rec_off.poll({"stop": None})
            rec_off.finalize({"stop": None})
            self.assertEqual(len(rec_off.records), 0)
            doff = decode_milestone_samples(binding, expected, rec_off.records, capture_meta=rec_off.capture_meta())
            self.assertEqual(doff["diagnosis_status"], "disabled")

            # Non-monotonic clock mid-run -> did-not-run while retaining earlier verified milestone!
            con_clk = Path(tmp) / "clock.log"
            clk_vals = iter([10_000, 11_000, 12_000, 9_000])
            rec_clk = ConsoleSampleRecorder(con_clk, binding, enabled=True, clock_ns=lambda: next(clk_vals))
            con_clk.write_bytes(binding.expected_handoff + lines[0])
            rec_clk.poll({"stop": None})
            rec_clk.poll({"stop": None})
            rec_clk.poll({"stop": None})
            rec_clk.finalize({"stop": "quiet"})
            self.assertTrue(rec_clk.clock_unordered)
            dclk = decode_milestone_samples(binding, expected, rec_clk.records, capture_meta=rec_clk.capture_meta())
            self.assertEqual(dclk["diagnosis_status"], "did-not-run")
            self.assertEqual(dclk["reason"], "NonMonotonicClock")
            self.assertEqual(dclk["complete_lines"], 1)

            # 4,096-byte per-sample cap on a 10 KiB burst + os.pread leaves fd offset at 0.
            con_big = Path(tmp) / "big.log"
            big_expected = b"".join(f"line-{i:04d}: {'x' * 100}\n".encode("ascii") for i in range(95))
            self.assertGreater(len(big_expected), 2 * MAX_SAMPLE_BYTES)
            con_big.write_bytes(binding.expected_handoff + big_expected)
            t_big = [1000]

            def clk_big() -> int:
                t_big[0] += 500
                return t_big[0]

            rec_big = ConsoleSampleRecorder(con_big, binding, enabled=True, clock_ns=clk_big)
            rec_big.poll({"stop": None})
            self.assertIsNotNone(rec_big._fd)
            assert rec_big._fd is not None
            # os.pread MUST never advance the underlying file descriptor offset!
            self.assertEqual(os.lseek(rec_big._fd, 0, os.SEEK_CUR), 0)
            rec_big.finalize({"stop": None}, drain_remaining=True)
            self.assertGreaterEqual(len(rec_big.records), 3)
            self.assertTrue(all(len(s.data) <= MAX_SAMPLE_BYTES for s in rec_big.records))
            dbig = decode_milestone_samples(binding, big_expected, rec_big.records, capture_meta=rec_big.capture_meta())
            self.assertEqual(dbig["diagnosis_status"], "observed")
            self.assertEqual(dbig["complete_lines"], 95)

            # Earlier contradiction is NEVER masked by a later file vanish / truncation!
            con_mask = Path(tmp) / "mask.log"
            t_m = [1000]
            rec_m = ConsoleSampleRecorder(con_mask, binding, enabled=True, clock_ns=lambda: t_m[0])
            con_mask.write_bytes(binding.expected_handoff + lines[0] + b"WRONG!\n")
            t_m[0] = 2000
            rec_m.poll({"stop": None})
            con_mask.unlink()
            t_m[0] = 3000
            rec_m.poll({"stop": None})
            rec_m.finalize({"stop": "quiet"})
            dmask = decode_milestone_samples(binding, expected, rec_m.records, capture_meta=rec_m.capture_meta())
            self.assertEqual(dmask["diagnosis_status"], "contradiction")
            self.assertEqual(dmask["reason"], "ProgramOutputMismatch")
            self.assertIn("ConsoleFileVanished", dmask["unresolved_reasons"])
            self.assertEqual(dmask["complete_lines"], 1)

            # Bool offset/seq spoofing, negative timestamps, and non-dict watchdog_state must never silently pass or crash!
            bad_off = ConsoleSample(1, False, binding.expected_handoff + expected, 10, 20, True, {}, binding.binding_digest)  # type: ignore[arg-type]
            self.assertEqual(decode_milestone_samples(binding, expected, [bad_off])["reason"], "InvalidSampleOffset")
            bad_seq = ConsoleSample(False, 0, binding.expected_handoff + expected, 10, 20, True, {}, binding.binding_digest)  # type: ignore[arg-type]
            self.assertEqual(decode_milestone_samples(binding, expected, [bad_seq])["reason"], "InvalidSampleSeq")
            neg_ts = ConsoleSample(1, 0, binding.expected_handoff + expected, -1, 20, True, {}, binding.binding_digest)
            self.assertEqual(decode_milestone_samples(binding, expected, [neg_ts])["reason"], "InvertedSampleInterval")
            bad_wd = ConsoleSample(1, 0, binding.expected_handoff + expected, 10, 20, True, "bad", binding.binding_digest)  # type: ignore[arg-type]
            d_wd = decode_milestone_samples(binding, expected, [bad_wd])
            self.assertEqual(d_wd["diagnosis_status"], "did-not-run")
            self.assertIn("InvalidWatchdogState", d_wd["unresolved_reasons"])

            # LiveObserver must reject string-typed `records` or bool-typed `ticks` from a faulty reader!
            for bad_payload in (
                '{"ticks": 1, "meta": {}, "records": ""}',
                '{"ticks": true, "meta": {}, "records": []}',
                '{"ticks": 1, "ticks": 1, "meta": {}, "records": []}',
            ):
                stub = Path(tmp) / f"stub_{abs(hash(bad_payload))}.py"
                stub.write_text(
                    f"import sys\nsys.stdin.buffer.read()\nsys.stdout.write({bad_payload!r})\n",
                    encoding="utf-8",
                )
                obs = LiveObserver(con_mask, binding)
                obs.command = lambda s=stub: [sys.executable, "-IB", str(s)]  # type: ignore[method-assign]
                with obs:
                    obs.publish(1.0, 1.1, 1.0, 10.0, "quiet", 0)
                self.assertIsNotNone(obs.loss, bad_payload)
                self.assertEqual(obs.meta.get("capture_status"), "did-not-run", bad_payload)


def main() -> int:
    if len(sys.argv) == 4 and sys.argv[1] == "--sample":
        try:
            raw_binding = _strict_json_loads(sys.argv[3])
            if not isinstance(raw_binding, dict):
                raise ValueError("binding must be a JSON object")
            _collect(Path(sys.argv[2]), AttemptBinding(**raw_binding))
        except (ValueError, TypeError) as exc:
            print(f"invalid --sample arguments: {exc}", file=sys.stderr)
            return 1
        return 0
    if "--unit" in sys.argv[1:]:
        argv = [sys.argv[0], *[a for a in sys.argv[1:] if a != "--unit"]]
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(DevLinuxMilestoneObserverTests)
        runner = unittest.TextTestRunner(verbosity=2 if "-v" in argv else 1)
        res = runner.run(suite)
        return 0 if res.wasSuccessful() else 1
    print("usage: python3 -IB scripts/rel01_milestone_observer.py --unit [-v]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
