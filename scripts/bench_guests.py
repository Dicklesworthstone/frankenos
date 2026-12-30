#!/usr/bin/env python3
"""FrankenOS against Linux on the same virtual machine (`fos-ooriy`, plan §30, G1 criterion 7).

One Linux program, `crates/frame/fos-boot/examples/linux_bench.rs`, runs from the same ext4 volume in a FrankenOS
guest and in a Linux guest. The guests take turns on one host: Linux, FrankenOS, FrankenOS, Linux is one block. The
number of blocks and every limit is written down before the first boot, and every sample is kept.

  bench_guests.py prepare --arch A --efi EFI --commit ID --program ELF --image-tool FOS_IMAGE --linux DIR
                          --disks NEW_DIR [--plant CELL]
  bench_guests.py run --accel hvf|kvm|tcg --disks DIR --out NEW_DIR [--smp N] [--blocks N] [--limit SECONDS]
  bench_guests.py evaluate --out DIR [--rows]

DIR for Linux holds Alpine's `minirootfs.tar.gz` and `linux-virt-*.apk`. ID is the commit that EFI was built from.
With `--plant` one cell expects a wrong answer, and the result has to be a failure. `evaluate` prints one JSON result
and, with `--rows`, what `registries/perf_ledger.toml` gets if every cell was measured.

Exit 0: every cell was measured as declared. That says nothing about who is faster. 1: a guest gave a wrong answer, or
a side was less stable than declared. 2: the comparison did not run as declared, so it has no result. A guest that
crashed, a sample that is missing and a processor that was only imitated (`tcg`) lead there too."""
from __future__ import annotations

import argparse
import collections
import gzip
import hashlib
import io
import json
import math
import os
import platform
import re
import secrets
import statistics
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_lab08 as lab08  # noqa: E402

ORDER = ("linux", "fos", "fos", "linux")
HARDWARE_ACCELS = ("hvf", "kvm")
BENCH_DONE_FAILED = re.compile(r"^bench done cells=\d+ failed=[1-9]\d*$")
# The work without a call. Both systems need the same time for it, or their clocks or processors differ.
CONTROL = "compute"
CONTROL_BAND = (0.95, 1.05)
# So many samples of each cell come from each boot (`SAMPLES` in the program).
SAMPLES = 5
# A batch has fewer calls and takes fewer nanoseconds than this. More is a damaged line.
TOO_MUCH = 10**15
# The most by which the boots of one system may spread, as the standard deviation of the logarithm.
MAX_LOG_SD = 0.25
CELLS = {
    "compute": "control", "clock_gettime": "PL-syscall", "getppid": "PL-syscall", "stat": "PL-syscall",
    "open_close": "PL-syscall", "read_4k": "PL-syscall", "write_4k": "PL-syscall", "write_sync_4k": "PL-syscall",
    "map_touch_1m": "PL-vm", "pipe_round_trip": "PL-syscall", "futex_round_trip": "PL-syscall",
    "spawn_wait": "PL-syscall",
}
SAMPLE = re.compile(r"^bench ([a-z0-9_]+) (\d+) (\d+)$")
MODULES = ("crypto/crc32c_generic", "lib/libcrc32c", "lib/crc16", "fs/mbcache", "fs/jbd2/jbd2", "fs/ext4/ext4",
           "drivers/block/virtio_blk")
INIT = """#!/bin/sh
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev 2>/dev/null
for m in /m/*; do insmod "$m" || echo "no module $m"; done
mkdir -p /data; mount -t ext4 /dev/vda /data || echo "bench failed: no volume"
uname -srm; nproc
/data/bin/bench run PLANTED
umount /data; poweroff -f
"""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cpio(files: list[tuple[str, int, bytes, tuple[int, int], str]]) -> bytes:
    out = io.BytesIO()
    for number, (name, mode, data, device, link) in enumerate(files, 1):
        body, raw = link.encode() if link else data, name.encode() + b"\0"
        head = (number, mode, 0, 0, 1, 0, len(body), 0, 0, *device, len(raw), 0)
        out.write(b"070701" + b"".join(b"%08X" % field for field in head) + raw)
        out.write(b"\0" * (-(110 + len(raw)) % 4) + body + b"\0" * (-len(body) % 4))
    return out.getvalue()


def linux_files(source: Path, out: Path, planted: str) -> dict[str, str]:
    """Write the packaged kernel, and an archive with Alpine's root, its ext4 modules and `INIT`."""
    root_file, package = (next(source.glob(f"**/{name}")) for name in ("minirootfs.tar.gz", "linux-virt-*.apk"))
    files = []
    with tarfile.open(root_file, "r:gz") as root:
        for member in root:
            name = member.name.removeprefix("./").strip("/")
            if not name:
                continue
            kind = {tarfile.DIRTYPE: 0o040000, tarfile.SYMTYPE: 0o120000}.get(member.type, 0o100000)
            body = root.extractfile(member) if member.isreg() or member.islnk() else None
            files.append((name, kind | member.mode, body.read() if body else b"", (0, 0),
                          member.linkname if member.issym() else ""))
    files.append(("m", 0o040755, b"", (0, 0), ""))
    with tarfile.open(package, "r:gz", ignore_zeros=True) as tar:
        names = set(tar.getnames())
        release = next(name for name in names if name.startswith("lib/modules/")).split("/")[2]
        for number, name in enumerate(MODULES):
            path = f"lib/modules/{release}/kernel/{name}.ko.gz"
            if path in names:
                module = gzip.decompress(tar.extractfile(path).read())
                files.append((f"m/{number}-{name.split('/')[-1]}.ko", 0o100644, module, (0, 0), ""))
        (out / "vmlinuz").write_bytes(tar.extractfile("boot/vmlinuz-virt").read())
    files += [("init", 0o100755, INIT.replace("PLANTED", planted).encode(), (0, 0), ""),
              ("dev/console", 0o020600, b"", (5, 1), ""), ("TRAILER!!!", 0, b"", (0, 0), "")]
    (out / "initrd").write_bytes(gzip.compress(cpio(files), 1))
    return dict(release=release, package=package.name, package_sha256=sha256(package.read_bytes()),
                root_sha256=sha256(root_file.read_bytes()))


def prepare(args: argparse.Namespace) -> int:
    """The signed FrankenOS disk with the program on its ext4 volume, that volume alone for Linux, and a Linux kernel."""
    import test_frm02_e2e as frame
    import test_rel01_e2e as rel
    if not re.fullmatch("[0-9a-f]{40}", args.commit):
        raise SystemExit("--commit is the whole name of a commit, 40 hexadecimal digits")
    args.disks.mkdir(parents=True)
    os.environ["BIG_SCRATCH"] = str(args.disks)
    efi, words = args.efi.read_bytes(), ("run", args.plant) if args.plant else ("run",)
    event = dict(arch=args.arch, attempt="bench-" + secrets.token_hex(6), case="dev-linux")
    guest = rel.prepare_guest(args.image_tool.resolve(), efi, event, secrets.token_hex(16),
                              args.program.resolve(), launch=("bin/bench", words))
    first, length, _ = frame.data_volume(guest.before)
    start, size = (first + 8) * 512, (length - 8) // 8 * 4096
    (args.disks / "fos.img").write_bytes(guest.before)
    (args.disks / "linux.img").write_bytes(guest.before[start:start + size])
    plan = dict(event, commit=args.commit, efi_sha256=sha256(efi), planted=args.plant, qemu=guest.qemu,
                firmware=guest.firmware, machine=guest.machine, cpu=guest.cpu,
                variables=frame.firmware_vars(args.arch, guest.firmware, guest.image, guest.selector),
                console=frame.CONSOLE_DEVICE, linux=linux_files(args.linux, args.disks, args.plant or ""))
    (args.disks / "plan.json").write_text(json.dumps(plan, indent=1, default=str))
    print(f"prepared {plan['attempt']} with Linux {plan['linux']['release']}")
    return 0


def boot(argv: list[str], log: Path, limit: float) -> tuple[str, int | str, float]:
    begun = time.monotonic()
    with open(log, "xb") as errors:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors)
        try:
            text, _ = proc.communicate(timeout=limit)
            stop: int | str = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            text, _ = proc.communicate()
            stop = "deadline"
    return text.decode("utf-8", "replace").replace("\r", ""), stop, time.monotonic() - begun


def processor() -> str:
    if sys.platform == "darwin":
        return subprocess.run(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True,
                              check=True).stdout.strip()
    return next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                 if line.startswith("model name")), platform.machine())


def run(args: argparse.Namespace) -> int:
    guest = json.loads((args.disks / "plan.json").read_text())
    images = {system: (args.disks / f"{system}.img").read_bytes() for system in ("fos", "linux")}
    machine = [guest["qemu"], "-machine", guest["machine"], "-accel", args.accel, "-cpu",
               guest["cpu"] if args.accel == "tcg" else "host", "-smp", str(args.smp), "-m", args.memory,
               "-display", "none", "-monitor", "none", "-no-reboot", "-nic", "none", "-device", "virtio-rng-pci"]
    args.out.mkdir(parents=True)
    version = subprocess.run([guest["qemu"], "--version"], capture_output=True, text=True, check=True).stdout
    # Written before the first boot. `evaluate` holds the samples to it.
    (args.out / "plan.json").write_text(json.dumps(dict(
        blocks=args.blocks, order=ORDER, cells=CELLS, samples=SAMPLES, max_log_sd=MAX_LOG_SD,
        control_band=CONTROL_BAND, accel=args.accel, smp=args.smp, memory=args.memory, limit=args.limit, argv=machine,
        qemu=version.splitlines()[0], host=f"{platform.system()} {platform.machine()} {processor()}",
        images={system: sha256(data) for system, data in images.items()}, prepared=guest), indent=1))
    port = "ttyAMA0" if guest["arch"] == "aarch64" else "ttyS0"
    for number, system in enumerate(ORDER * args.blocks):
        disk = args.out / f"disk-{system}.img"
        disk.write_bytes(images[system])
        drive = ["-drive", f"if=virtio,format=raw,file={disk}"]
        if system == "fos":
            argv = [*machine, "-serial", f"file:{args.out}/serial-{number}.log", "-device", "virtio-serial-pci,id=vs0",
                    "-chardev", "stdio,id=vcon0,signal=off", "-device", guest["console"],
                    "-drive", f"if=pflash,format=raw,readonly=on,file={guest['firmware']}", *guest["variables"], *drive]
        else:
            argv = [*machine, "-serial", "stdio", "-kernel", str(args.disks / "vmlinuz"), "-initrd",
                    str(args.disks / "initrd"), "-append", f"console={port} quiet panic=-1 rdinit=/init", *drive]
        load = os.getloadavg()[0]
        text, stop, took = boot(argv, args.out / f"qemu-{number}.log", args.limit)
        (args.out / f"text-{number}-{system}.log").write_text(text)
        lines = text.split("\n")
        row = dict(boot=number, system=system, stop=stop, load=round(load, 1), seconds=round(took, 2),
                   said=[line for line in lines if line.startswith(("bench done", "bench failed"))],
                   samples=[[m[1], int(m[2]), int(m[3])] for m in map(SAMPLE.match, lines) if m])
        with open(args.out / "samples.jsonl", "a", encoding="utf-8") as out:
            out.write(json.dumps(row) + "\n")
        print(f"boot {number} {system} stop={stop} seconds={took:.1f} load={load:.0f} {row['said']}", flush=True)
    return 0


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token!r}")


def _strict_json(raw: str | bytes) -> Any:
    return json.loads(raw, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_json_constant)


def _valid_sample(sample: Any) -> bool:
    return (
        isinstance(sample, (list, tuple))
        and len(sample) == 3
        and isinstance(sample[0], str)
        and all(type(n) is int and 0 < n < TOO_MUCH for n in sample[1:])
    )


def spread(values: list[float]) -> float:
    return statistics.stdev(map(math.log, values)) if len(values) > 1 else 0.0


def judge(plan: dict[str, Any], boots: list[dict[str, Any]]) -> dict[str, Any]:
    """What the boots say, held to what `plan` declared. The value of a boot is the median of a cell's samples, in
    nanoseconds for one operation, and that of a system in a block the geometric mean of its two boots."""
    raw_order = plan.get("order")
    order = tuple(raw_order) if isinstance(raw_order, (list, tuple)) else ()
    blocks = plan.get("blocks")
    valid_blocks = type(blocks) is int and blocks >= 1
    cells_spec = plan.get("cells") if isinstance(plan.get("cells"), dict) else {}
    wanted = [(number, system) for number, system in enumerate(order * blocks)] if valid_blocks else []
    finished = f"bench done cells={len(cells_spec)} failed=0"
    wrong = [
        f"boot {row['boot']} {row['system']}: {line}"
        for row in boots
        for line in row["said"]
        if isinstance(line, str) and (line.startswith("bench failed") or BENCH_DONE_FAILED.fullmatch(line))
    ]
    prepared = plan.get("prepared")
    planted = prepared.get("planted") if isinstance(prepared, dict) else None
    if planted and not wrong:
        wrong.append(f"planted fault {planted!r} did not fail")
    missing = []
    if not valid_blocks:
        missing.append(f"blocks {blocks!r} must be a positive integer")
    if [(row["boot"], row["system"]) for row in boots] != wanted:
        missing.append("the boots are not those declared")
    if order != ORDER:
        missing.append(f"boot order {list(order)} is not {list(ORDER)}")
    if type(plan.get("samples")) is not int or plan["samples"] < 1:
        missing.append(f"samples {plan.get('samples')!r} must be a positive integer")
    max_log_sd = plan.get("max_log_sd")
    valid_max_log_sd = type(max_log_sd) in (int, float) and math.isfinite(max_log_sd) and max_log_sd > 0
    if not valid_max_log_sd:
        missing.append(f"max_log_sd {max_log_sd!r} must be finite and positive")
    if not cells_spec:
        missing.append("no benchmark cells were declared")
    elif CONTROL not in cells_spec:
        missing.append(f"{CONTROL}: control cell was not declared")
    missing += [f"boot {row['boot']} {row['system']}: stop={row['stop']} said={row['said']}" for row in boots
                if type(row["stop"]) is not int or row["stop"] != 0 or row["said"] != [finished]]
    accel = plan.get("accel")
    if accel == "tcg":
        missing.append("the processor was imitated")
    elif accel not in HARDWARE_ACCELS:
        missing.append(f"accel {accel!r} is not a hardware accelerator")
    # A batch without a call, or one so short that the clock did not see it, says nothing about a call. It is missing.
    boots = [dict(row, samples=[sample for sample in row["samples"] if _valid_sample(sample)])
             for row in boots]
    for row in boots:
        counts = collections.Counter(name for name, _, _ in row["samples"])
        missing += [f"boot {row['boot']} {row['system']}: {counts[cell]} samples of {cell}, not {plan.get('samples')}"
                    for cell in cells_spec if counts[cell] != plan.get("samples")]
        missing += [f"boot {row['boot']} {row['system']}: unexpected cell {cell}"
                    for cell in sorted(set(counts) - set(cells_spec))]
    values: dict[str, list[float | None]] = {}
    for cell in cells_spec:
        values[cell] = []
        for row in boots:
            each = [took / count for name, count, took in row["samples"] if name == cell]
            values[cell].append(statistics.median(each) if each else None)
    size, cells, unstable = len(order), {}, []
    if size > 0 and valid_blocks and valid_max_log_sd:
        for cell, lane in cells_spec.items():
            whole = []
            for start in range(0, len(boots) - size + 1, size):
                block = list(zip(boots[start:start + size], values[cell][start:start + size]))
                if all(value for _, value in block) and [row["system"] for row, _ in block] == list(order):
                    whole.append({system: statistics.geometric_mean([v for row, v in block if row["system"] == system])
                                  for system in ("linux", "fos")})
            if len(whole) != blocks:
                missing.append(f"{cell}: {len(whole)} complete blocks, not {blocks}")
            if not whole:
                continue
            series = lab08.evaluate_paired_series(dict(
                polarity="cost", predeclared_blocks=blocks, max_log_sd=max_log_sd,
                block_pairs=[dict(incumbent=pair["linux"], candidate=pair["fos"]) for pair in whole]))
            if any(series.get(key) is None for key in ("geom_mean_ratio", "ci_95_low", "ci_95_high")):
                missing.append(f"{cell}: {series.get('code') or series['verdict']} {series.get('detail', '')}")
                continue
            sides = {system: [v for row, v in zip(boots, values[cell]) if v and row["system"] == system]
                     for system in ("linux", "fos")}
            spreads = {system: round(spread(side), 4) for system, side in sides.items()}
            if series["variance_failed"] or max(spreads.values()) > max_log_sd:
                unstable.append(cell)
            cells[cell] = dict(
                lane=lane, blocks=len(whole), linux_ns=round(statistics.geometric_mean([p["linux"] for p in whole]), 3),
                fos_ns=round(statistics.geometric_mean([p["fos"] for p in whole]), 3), ratio=series["geom_mean_ratio"],
                low=series["ci_95_low"], high=series["ci_95_high"], log_sd=series["log_sd"], spread=spreads,
                verdict=series["verdict"], samples=sorted(took / count for row in boots if row["system"] == "fos"
                                                          for name, count, took in row["samples"] if name == cell))
    band = plan.get("control_band")
    valid_band = (
        isinstance(band, (list, tuple))
        and len(band) == 2
        and all(type(bound) in (int, float) and math.isfinite(bound) and bound > 0 for bound in band)
        and band[0] <= band[1]
    )
    if not valid_band:
        missing.append(f"control_band {band!r} must be a positive finite [low, high] pair")
    else:
        low, high = band
        control = cells.get(CONTROL)
        if control is None:
            if CONTROL in cells_spec:
                missing.append(f"{CONTROL}: control cell produced no measured result")
        elif not low <= control["low"] <= control["high"] <= high:
            missing.append(f"{CONTROL}: {control['low']} to {control['high']} is not within {low} to {high}")
    if valid_blocks and blocks < lab08.MIN_ABBA_BLOCKS:
        missing.append(f"{blocks} blocks were declared, a result needs {lab08.MIN_ABBA_BLOCKS}")
    status = "failed" if wrong else "did_not_run" if missing else "failed" if unstable else "measured"
    return dict(status=status, embedding="Native", wrong=wrong, missing=missing, unstable=unstable, cells=cells)


def ledger(plan: dict[str, Any], result: dict[str, Any], samples: str) -> str:
    """One row for each cell but the control, whose ratio stands in every row."""
    guest, control = plan["prepared"], result["cells"][CONTROL]
    rows = []
    for cell, got in result["cells"].items():
        if cell == CONTROL:
            continue
        sync = cell == "write_sync_4k"
        # The nearest sample at or above each share of all of them, in whole microseconds.
        p50, p95, p99 = (int(got["samples"][math.ceil(share * len(got["samples"])) - 1] / 1000)
                         for share in (0.50, 0.95, 0.99))
        rows.append(dict(
            id=f"{got['lane']}/{cell}/{guest['arch']}-{plan['accel']}", subsystem="LAB.08", embedding="Native",
            commit=guest["commit"], host=f"{plan['host']}, {plan['qemu']}, {plan['accel']}, {plan['smp']} processors",
            filesystem="ext4 on virtio-blk", durability_class="Sync" if sync else "Async",
            batch_size=1, flush_interval_ms=0, durability_barriers=2 if sync else 0,
            samples=len(got["samples"]), p50_us=p50, p95_us=p95, p99_us=p99,
            throughput_ops_s=max(1, round(1e9 / got["fos_ns"])),
            fixture=f"linux_bench {guest['program_sha256']}, EFI {guest['efi_sha256']}, samples.jsonl {samples}",
            replay_cmd=f"python3 -IB scripts/bench_guests.py run --accel {plan['accel']} --smp {plan['smp']} "
                       f"--blocks {plan['blocks']} --disks DISKS --out OUT",
            linux_ratio_claimed=True, incumbent=f"Linux {guest['linux']['release']} ({guest['linux']['package']})",
            ab_blocks=got["blocks"], candidate_ps=round(got["fos_ns"] * 1000), incumbent_ps=round(got["linux_ns"] * 1000),
            ratio_milli=round(got["ratio"] * 1000), ratio_low_milli=round(got["low"] * 1000),
            ratio_high_milli=round(got["high"] * 1000), control_milli=round(control["ratio"] * 1000),
            notes="Median of a boot's samples, geometric mean of a block's two boots and of the blocks, 95 % Student "
                  "interval of the logarithm. A percentile is one of FrankenOS's batches. No gate threshold is judged."
                  + " The barriers are the least that Sync asks for. Nobody has counted them." * sync))
    lines = []
    for row in rows:
        lines.append("\n[[entries]]")
        lines += [f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in row.items()]
    return "\n".join(lines) + "\n"


def evaluate(args: argparse.Namespace) -> int:
    try:
        plan = _strict_json((args.out / "plan.json").read_text(encoding="utf-8"))
        if not isinstance(plan, dict):
            raise ValueError("plan.json must be a JSON object")
        raw = (args.out / "samples.jsonl").read_bytes()
        boots = [_strict_json(line) for line in raw.splitlines()]
        if any(not isinstance(row, dict) for row in boots):
            raise ValueError("samples.jsonl rows must be JSON objects")
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        result = dict(status="did_not_run", embedding="Native", wrong=[], missing=[str(exc)], unstable=[], cells={})
        print(json.dumps(result, indent=1))
        return 2
    result = judge(plan, boots)
    print(json.dumps(result, indent=1))
    if args.rows and result["status"] == "measured":
        print(ledger(plan, result, sha256(raw)))
    return dict(measured=0, failed=1, did_not_run=2)[result["status"]]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    steps = parser.add_subparsers(dest="step", required=True)
    make, measure, tell = (steps.add_parser(name) for name in ("prepare", "run", "evaluate"))
    make.add_argument("--arch", required=True, choices=("x86_64", "aarch64"))
    for name in ("efi", "program", "image-tool", "linux", "disks"):
        make.add_argument(f"--{name}", required=True, type=Path)
    make.add_argument("--commit", required=True)
    make.add_argument("--plant", choices=tuple(CELLS))
    for name in ("disks", "out"):
        measure.add_argument(f"--{name}", required=True, type=Path)
    measure.add_argument("--accel", required=True, choices=("hvf", "kvm", "tcg"))
    measure.add_argument("--smp", type=int, default=1)
    measure.add_argument("--memory", default="512M")
    measure.add_argument("--blocks", type=int, default=lab08.MIN_ABBA_BLOCKS)
    measure.add_argument("--limit", type=float, default=120)
    tell.add_argument("--out", required=True, type=Path)
    tell.add_argument("--rows", action="store_true")
    args = parser.parse_args()
    return dict(prepare=prepare, run=run, evaluate=evaluate)[args.step](args)


if __name__ == "__main__":
    sys.exit(main())
