# Negative Evidence and Do-Not-Retry Ledger

> Maintained under `REL.02` (plan §§30.5, 31.7, Doctrine C6/C9).
> Optimization campaign preflights read the `DO-NOT-RETRY` predicates below and
> refuse any candidate that matches an active predicate without a recorded
> decision revision.

## Active Do-Not-Retry Predicates

| ID | Category | Predicate | Reason / Resolution |
| --- | --- | --- | --- |
| `DNR-001` | C9 structural | `global-kernel-lock` | Prohibited interim substitute (plan §2.1 C9, Bet B7). Never reintroduce a global kernel lock. |
| `DNR-002` | C9 structural | `single-address-space-vm-lock` | Prohibited interim substitute (plan §2.1 C9). VM paths must stay shardable per core/range. |
| `DNR-003` | C9 / C5 | `non-durable-benchmark-mode` | Non-durable mode cannot be reported as a benchmark or comparative performance result. |
| `DNR-004` | C1 / GOV.02 | `wildcard-unsafe-allowlist` | Wildcard or directory-inferred unsafe crate admission is forbidden; admit exact `(package, target_kind, target_name)` tuples only. |

<!-- DO-NOT-RETRY: DNR-001 | global-kernel-lock | Prohibited interim substitute (plan §2.1 C9) -->
<!-- DO-NOT-RETRY: DNR-002 | single-address-space-vm-lock | Prohibited interim substitute (plan §2.1 C9) -->
<!-- DO-NOT-RETRY: DNR-003 | non-durable-benchmark-mode | Non-durable mode cannot produce benchmark credit (C5/C9) -->
<!-- DO-NOT-RETRY: DNR-004 | wildcard-unsafe-allowlist | Exact target tuple admission required (C1/FOS-INV-01) -->

## Python landing controls

- C5 / `fos-vqa0s`. In the `0e8593f` committed static run, the
  interruption and routing tests both failed. Delaying only the former
  fixture's interpreter startup by 1.25 seconds reproduces the loss of
  its first verdict. The one-second timer could expire before the first
  assertion ran. Start that timer only once the blocking method signals
  entry on a separate pipe. A missing signal or premature exit fails the
  test. Keep the original verdict stream, the deadline after entry and
  every production admission rule unchanged.

## Graft reference probes

- C5 / C8, `fos-4mcko`. On a disposable x86_64 Linux 6.12.121 guest,
  strace 6.1 labeled call 335 `syscall_0x14f` without injecting an error.
  The child died on SIGILL. The old census parser also accepted a missing
  injection in a complete synthetic trace. No observation from either
  failed control counts. A first filter trial reported EPERM at 335 and
  still saw SIGILL. Require the tracer to recognize the reference names
  before the scan, a default-deny filter independent of the tracer, and
  agreement between the child's results and every trace row. The census
  records the names the tracer recognized. Only separate behavior probes
  can establish what the running kernel implements.

## Frame bring-up

- C5 / `fos-n2tl3` found that x86 assumed a spin delay implied timer
  expiry and Arm ignored exhaustion of the status poll. Older boots
  demonstrate delivery only. Require a fresh pending vector or an asserted
  timer condition before unmasking and one handler entry afterwards.

- C8 / `fos-n2tl3` found that taking the minimum and maximum executable
  section addresses could mark a gap or read-only data executable. Reject
  those layouts before constructing the early identity tables.

- C5 / `fos-n2tl3` found that the signed Arm probe ended at the loader.
  x86 preserved a writable snapshot across CR3. Neither old marker stream
  demonstrates a protected Frame copy. Require the MMU observations on both
  architectures and reject a signed loader followed by an empty copy.

- C1 / `fos-aw9zc` remains open. The isolated Frame and EFI targets contain
  unsafe sites while the GOV.02 inventory is empty. QEMU boot evidence cannot
  qualify the unsafe ledger.
- C8 / `fos-typ` fixed an invented timer interrupt on incomplete Arm descriptions.
  Refuse a missing or invalid physical timer PPI before programming the GIC.
- C1 / C8 / `fos-n2tl3` found seven raw Arm table reads that trusted firmware
  pointers or checksums as bounds. The EFI loader now checks the header and
  full span in one live EFI descriptor before reading. Requiring ACPI memory
  for the installed device tree rejected QEMU's type 4 blob. Allow type 4 only
  at the installed DT address before exiting boot services. The remaining private
  read assumes initialized, stable firmware memory. Reject unmapped spans.
  Its compiled inventory and unsafe-ledger coverage still require `fos-aw9zc`.
- C5 / `fos-n2tl3` found that a healthy marker stream could carry unknown
  fields or continue after a claimed stall. The judge rejects both. The
  full-native lane requires a separate observed stall before it can pass.
- C8 / `fos-n2tl3` corrected optional ESP settings that could silently default
  on read errors, accept duplicate keys or ignore an x86 granule request.
  Only a missing config selects file-level defaults.

## REL.01 console observation

- C5 / C8 / `fos-55nt7`. On the recorder in `2852e75` a synthetic
  read that ended at tick 11 against a ceiling of 10 earned a record.
  Two unchanged polls charged zero for file access. A different inode
  on first open supplied bytes before its identity was checked. Include
  the ending clock sample and idle polls, verify the first descriptor
  and keep late or foreign bytes out of the transcript. This is a host
  diagnostic control. It provides no guest timing evidence.

- C5 / `fos-g7zzo`. At `8f15167` the two-guest command parsed both
  program paths and forwarded neither. With the development root embedded,
  that left four program cases per ISA without their input. Separately,
  the summary helper could credit an empty selection, an unknown ISA or
  a repeated ISA. Keep each program with its matching image and require
  a nonempty, distinct, supported inventory. An unavailable program
  leaves the affected cases unrun. Routing alone earns no boot credit.

- C5 / C8 / `fos-55nt7`. At `edf57c3` the diagnostic could pair a
  complete transcript with another attempt's terminal evidence. It also
  treated the string `"false"` as success, accepted a boolean exit status
  as zero and could report agreement after a host interruption. Require
  a matching attempt, explicit typed checks, both disk digests and a clean
  exit. Preserve capture failures even without a reason string. In 2,812
  synthetic terminal controls over two saved consoles, 270 false positives
  and ten exceptions became refusals. Both valid controls still agreed.
  These observations grant no guest or deadline credit.

## First Breath observation

- C5 / C8 / `fos-yhb71`. At `99db044` the Simulated correlator withheld
  ownership for a recorder-reported lost send but granted it when the entire
  witness was absent. The retained `e015316` simulator emitted neither
  round's send on x86-64/4 KiB and Arm/4 and 16 KiB. All three received
  credit despite the gap. Require a bounded audit slice and a challenge-bound
  receive and send for each owner before granting credit. Preserve observed
  failures even with incomplete coverage. These controls establish no Native
  process ownership.
- C5 / C8 / `fos-yhb71`. At `cab562b`, replacing a refusal code with
  an object or array stopped the Simulated judge with a type error. Other
  malformed refusals could be counted as the planted acceptance. A canary
  placed in each of 237 observation fields separately survived in 11 failure
  reports. The judge also accepted an unrelated teardown sender or a
  sibling sharing the dispatch region. Distinguish malformed evidence
  from an observed acceptance, check the sender and region allocation,
  and remove producer metadata from canary failures.

## Abandoned Optimizations and Killed Hypotheses

No performance optimization campaigns (`LAB.08` / §30.5) have run yet on G0.
Performance remains unmeasured; all numeric design thresholds in `README.md`
and `registries/claims.toml` remain `[TARGET]` entries with zero measurement
credit.
