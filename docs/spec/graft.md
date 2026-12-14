# Graft compatibility evidence

## Scope

[GFT.01, G0](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (`fos-yrvoc`, §§14.2,
14.4–5, 14.12, 32.7 and Appendix B) covers a Linux process in a single zone.
Graft consumes the Nucleus capability interface, one confined instance per
zone (DEC-06). A zone-local descriptor,
PID or credential conveys no host authority. This increment checks the
inputs and output of the table generator and probes a Linux incumbent. It implements
no syscall or zone.

## Objects and transitions

Freeze a separate census per ISA and corpus, including binary identity,
calls, flags, ioctl requests and synthetic paths. Freeze the pass list
before running either side. Preserve each unsupported or unobserved case.
Only a reviewed change under B.8 may change membership.

| Tier | Workload and first gate | First positive path under /proc/self | Negative control |
| --- | --- | --- | --- |
| 0 | Static Rust and musl, BusyBox at G1 | status | fos-missing-status |
| 1 | Dynamic glibc, shell, package manager at G2 | limits | fos-missing-limits |
| 2 | Toolchains and language runtimes at G2 | statm | fos-missing-statm |
| 3 | Sandboxes at G2, namespaces, tracing and rings at G3 | uid_map | fos-missing-uid_map |
| 4 | Permanent refusals under B.3 | None | /dev/kvm hidden by zone policy |

The [probe registry](../../registries/linux_abi.toml) names the source
for each ISA. The first four tiers each require two observations per ISA,
16 in all. Tier 4 adds one policy refusal per ISA, never a successful
device access. Keep those two separate from the 16 incumbent observations.
The full workload denominators remain unknown until tracing. The path
samples cannot substitute for them.

The first flag group records the three named file access modes from
[open(2), File access mode](https://man7.org/linux/man-pages/man2/open.2.html#NOTES).
These are alternative encodings of the same field. Combining read-only
and write-only does not request read-write. Keep the unnamed special mode
outside this group. Each ISA needs its own value and source. The static
check compares both generated modules against the published encodings.
The Linux control reopens a private memory file in each generated mode,
checks reads and writes independently, and verifies the final byte.
Count the six operations per ISA separately from the path inventory.

The first number inventory covers 22 calls for identity, descriptors,
memory files and pipes. On Linux, `python3 -IB scripts/probe_linux_abi.py`
uses [strace -n](https://man7.org/linux/man-pages/man1/strace.1.html) on its
own child. The child checks visible data and return values. The tracer
keeps only the ordered names and numbers of successful calls between two
markers. A missing event, reordered operation, inconsistent repeat or
number collision invalidates the trace. Failure to run the observer gives
no evidence. Never retain paths, arguments, addresses, descriptor values
or process IDs.

Keep separate Linux observations for x86_64 and aarch64 in
`registries/linux_abi_observations.json`. Each source identifies this probe
version and its ISA. Check the registry and generated lookup against every
observed pair, including number zero. The initial rows are all absent in
Graft. Linux observations grant no implementation, decoder or tier credit.

Capture the raw entry including architecture, instruction pointer, call
number and six full-width arguments. Run the inherited filter stack first,
including after debugger substitution. Only on allowance look up the number,
decode, check the zone grant and dispatch. Linearize at the underlying
capability operation. A denied filter action performs no lookup or gap write.

## Invariants

FOS-INV-10 requires the dependency-edge check and a separate authorization
trace. The static check rejects a missing source, a substituted ISA,
an unregistered subject or a claimed layout. A probe definition identifies
a procedure. Only a terminal result on its own ISA supplies an observation.
Use published manuals, POSIX, System V, architecture supplements, library
documentation, published test behaviour or retained black-box Linux traces.
Never consult kernel implementation source. Generate constants from reviewed
rows only. For layouts require caller-owned sentinel buffers, varied alignment,
stride, padding, compiler, library, architecture and retained traces before
admission. A path observation cannot establish a layout.
Every probe identifier for a numeric fact must bind exactly one ISA as a hyphen-delimited
component. All fields of a record agree on its stride and record alignment
within that ISA. Implemented calls name a handler and a per-ISA probe.
Absent calls have no tier, even when they have a registered number.
Tier 4 is reserved for refusals. Number lookup is for use after filtering
and distinguishes an unregistered number from a registered absent call.

## Failures

After filtering, unknown numbers return `ENOSYS` and have no tier. Missing
synthetic paths return `ENOENT`. Keep permanent refusals distinct from
absent features even for equal errors. Record the first gap immediately
per executable and feature, then aggregate repetitions with the zone and
launch region. Preserve cancellation and unknown completion. Retry only a
fresh read. Never credit a timeout, interrupted run or absent witness.

## Nerve interface

Future R0 coverage and gap readers need scoped inspection authority and
clearance. Return the tier, architecture, expected and observed counts,
status and source. Keep raw arguments, host identifiers and file contents
out of the report. The development probes expose no service binding.

## Lab scenarios

Run `python3 -B scripts/test_graft_spec.py -v` for static controls.
On each Linux ISA with Python 3.11+ and strace supporting syscall numbers,
run `python3 -IB scripts/test_graft_spec.py --probe-syscalls`. Compare
the fresh trace with the generated constants, lookup indices and absent
entries. The generator resolves `reference = "graft-v1"` against the paired
observations in its checkout. A missing reference file is unavailable.
An omitted call, swapped source, stale probe digest or wrong number fails.
The trace workload uses a private memory file and an anonymous pipe. It
requires access to its own procfs entries. An observer that cannot trace
its own child supplies zero evidence.
On each Linux ISA run `python3 -IB scripts/test_graft_spec.py --probe-open-modes`.
The probe reports only the ISA, source and registry digests, case, operation, expected
and observed result, and counts. Unsupported hosts exit 2.
Run `rch exec --require-remote --source-content-receipt -- cargo test --locked --offline -p registry-check --test graft -- --nocapture`
on Linux. Each test reads one byte from its positive path, then attempts
one nonexistent sibling. Require one byte and a not-found error respectively.
Close both descriptors by scope exit. Keep only architecture, public case,
step, outcome and errno. A mismatch stops that pair. Never open the Tier 4
device. Repeat on the other ISA separately. Hosted Linux observations
give no Graft or Native credit.

## Open questions

The owner retains the §32.7 header-licensing decision. Admit no header
constants. GFT.01 still owes the complete registry, generated tables and
interface requirements. LAB.07 and LAB.13 own workload and trace comparison.
