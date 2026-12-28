# Boot loader, image format, and BootInfo contract

## Scope

The signed QEMU handoff exercises ELF staging and STO.02 in the running guest.
Its validation-only `FOS-G1-STAGE-V1\0` manifest signs, in order, SHA-256 of
BootInfo, kernel ELF and bootfs, the BLAKE3 root of the bootfs metadata, and
SHA-256 of the staged 4 KiB ELF span. All five hashes are raw 32-byte values.
Use the public probe key exclusively for this test lane. Check identity before
firmware exit. Stage the ELF into a zero-filled page. Before switching roots,
Frame reserves four contiguous 4 KiB pages in the loaded image for the padded
BootInfo, staged ELF and two archive pages. Exclude the complete span from the
free pool. Each identity leaf must be supervisor-only, read-only and NX,
including across a 2 MiB boundary. Refuse overlaps with text, guards or user
leaves. After switching roots, require a precise, recovered supervisor write
fault on each page and unchanged contents. Only then lend the read-only pages
to Nucleus. Recheck the signed BootInfo digest over the original wire length,
reject nonzero page padding, check the staged digest and mount the protected
archive with its signed root. Before any user entry require the sealed, read-only
`/etc/os-release` body to occupy exactly the second archive page with zero
padding. The inactive root may preinstall one read-only, non-executable
user alias for this page alone. The four identity mappings stay privileged.
Reserve the alias address separately from the stack and control page. Without
the signed archive the alias must be unmapped. After the isolation fault the
linked user program must read the file and take a precise write permission
fault on its first byte. Require `elf=1 bootfs=1 file=1` at ready on this
lane along with `protected=4`. With a boot disk, the boot path also rereads
that page from `\EFI\FOS\BOOTFS.BIN` on the ESP through `blockd` after
firmware exit, and the mounted archive must accept it against its sealed page
hash (`drivers.md`). The guest runs only its linked code.
Choose the ESP and the optional data partition from one validated primary
GPT during the disk loan. A failed sector-zero read, a refused device access
or a failed boot-volume check precludes the data write. Count the record
as read back only when a successful completion delivered a full sector and
every byte matches, including for an all-zero record.
External entry, durable slot selection, production trust and an executable
init remain separate steps.

### Signed slot check before staging (§§6.4, 21.3 and 22.9)

Keep the original 240-byte stage record and require two more signed records
in the same `BOOT.SIG`. Require exactly 512 bytes. Verify all three Ed25519
signatures and the loader's selection before staging. Use little-endian
integers and the following validation-only domains (including the final NUL).

* At 240, the root signs a 72-byte certificate containing
  `FOS-QEMU-CERT-1\0`, an eight-byte channel, a 32-byte release public key
  and two u64 validity times. Its 64-byte signature follows. Require the
  loader's channel, time in [start, end), a distinct release key, and no
  revoked key. The probe key has no signing role in this chain.
* At 376, the release key signs the 72 certificate bytes followed by a
  72-byte statement containing `FOS-QEMU-SLOT-1\0`, BootInfo ISA and slot
  (u32 each), generation and security epoch (u64 each), and SHA-256 of
  the entire original stage record. Its 64-byte signature ends the file.
  Require the boot ISA, selected slot and generation, epoch at least the
  floor, matching stage digest and exact selected SHA-256 of the 144 signed
  bytes. A newer signed release alone cannot change the selection.

The first QEMU profile pins its own public test root, channel `qemu-dev`,
time 150, slot 0, generation 4, floor 7 and selected digest per ISA in
the loader, independently of the ESP. Require both `probe_chain=1` and
`probe_journal=1` on signed loader success. Exercise signed rollback,
wrong slot, unselected newer
release, exchanged ISA, broken signatures and missing or oversized chains
before firmware exit. In the lab also change the trusted time, revocation
list, channel, generation, root and stage independently. These fixtures
cannot authorize execution or establish a live clock, protected journal,
rollback resistance, measured boot or production key custody.

### Initial cold journal handoff

In the signed guest, carry a read-only copy of the initial REL.01
`ColdUpdateJournal::new_idle` segment in `\EFI\FOS\COLD.BIN`. This is the
512-byte sector at offset 8192 for generation 1. Require the exact length
and authenticate the first 480 bytes under the `FOS-COLD-JOURNAL-V1\0`
HMAC-SHA-256 domain with a dedicated public fixture key (SHA-256 of ASCII
`frankenos public qemu journal test seed v1`). The loader pins
the initial generation and floor independently of the sector. A valid MAC
alone never selects a generation. Check the committed payload digest over
LE32(kernel length), ELF, LE32(archive length), archive, in that order,
exactly as REL.01 packs the raw payload. Journal slot A is encoded as 1
and corresponds to BootInfo slot 0. Require the canonical initial state,
including the previous digest and all unused bytes. Refuse trial, fallback,
wrong floor, wrong generation, truncation, extra bytes or digest mismatch
before staging. Scrub both records from the loader scratch page. No guest
writes the ESP or a journal. Raw partition discovery, independent selector
freshness, protected keys and trial debits remain open.

### Cold selector recovery (UCR-20, fos-8anmv)

For the REL.01 record format, the selector comes from outside the partition.
It names a nonzero generation and SHA-256 of the complete 512-byte sector
including its MAC. Read the sector at offset 0 for even generations and 8192
for odd ones. Verify framing, domain MAC, generation, floor and exact digest.
A different authenticated body at the same generation in the spare is a
conflict. Neither a torn spare nor a fully written next generation supersedes
the published selector. Losing the selected sector requires recovery even if
an older sector still authenticates. Never infer the selector from disk.

The fixed guest checks just its selected sector against the canonical
generation-one state and the signed payload above. The partition reader runs
in the lab with an independently supplied selector and confers no authority
to launch a trial. Exercise all byte cuts of a spare write with the selector
on either side of publication, and corrupt the active sector after debit.
Compare the host and allocation-free loader at each step. This covers the
FrankenOS record layer only. The upstream journal storage, protected
publication and recovery on a real device still require separate checks.

### QEMU readback of the selected raw slot

For a fresh REL.01 validation disk, provision a separate disposable EDK2
variable store before launching QEMU. The vendor variable `FosRel01`
contains `FOSRAW01` followed by four SHA-256 values in order ([or the
dev form](#sealed-init-under-the-local-dev-root)). Pin the
generation-one journal sector, signed envelope, layout identity and the
partition map used by blockd. Hash the device sector count as LE64 followed
by the first 48 bytes of each of the ten occupied GPT entries, in order
with no gaps. Use an independently built, host-verified copy for these
inputs. Never derive the pins from the running guest's disk.

Read the variable before leaving firmware. On the BSP, after the sealed
ESP read and before writing DATA or starting either user program, require
the original GPT snapshot to match the pin. Read the journal and selected
slot through read-only blockd volumes. Require the initial Idle publication
on A, rollback floor at least one, the pinned validation key and envelope,
valid kernel and sidecar, a mounted STO.02 archive and a sealed read of
`/etc/os-release`. Refuse a missing selector on the REL.01 disk, a missing
disk with a selector, a mismatched pin or damaged bytes. Emit a separate
`FOS_SLOT:verified` observation only after successful readback.

This check validates the installed bytes after firmware exit. The public
keys, writable guest variable store and fixed selector confer no production
trust or external execution authority. Without a selector accept only the
Frame probe layout with one ESP in entry zero and optionally DATA in
entry one. A partial REL.01 table must not select the probe path by
dropping an entry. Neither path transfers control to slot code.

### Sealed init under the local dev root

The owner's local dev root (§22.9, DEC-66, `fos-n2tl3`) is an Ed25519 key
held outside the repository, at `~/.config/frankenos/qemu-dev-root.pem`
on the owner's machine. Its public half is the loader's `QEMU_DEV_ROOT`
constant. A loader built with `None` runs nothing from any bootfs. Agents
sign with the key only through `openssl pkeyutl -sign -rawin`. They never
print, copy or move it.

A selector can grant execution. `FOSRAW02` carries the four `FOSRAW01`
pins, then a 32-byte release key, then the root's 64-byte signature over
`FOS-QEMU-DEV-RELEASE-V1\0`, the ISA as LE16 (1 x86_64, 2 aarch64) and that
key. The variable holds exactly 136 or 232 bytes. Before firmware exit,
refuse a `FOSRAW02` selector with `reason=raw_authority` at the loader
stage in each of these cases:
- the loader embeds no root;
- the root is a fixture key;
- the release key is a fixture key;
- the signature does not verify for this ISA.

Never fall back to validation in any of them. `FOSRAW01` keeps the pinned
fixture release key and grants validation only.

The release key in the selector must sign the slot envelope. Under a grant,
open `/sbin/init` from the mounted slot bootfs after `/etc/os-release`. It
must be mode r-x and at most four pages. Check every page against the
sealed root and stop at the file's length. Run those bytes through the
general loader path in place of the program linked into the loader. A
granted slot without that file is refused (`reason=raw_init`). Without a
grant, read nothing more from the bootfs and run only the linked program.

A granted slot may also seal a console service, `/sbin/consoled`, that its
init is a client of (`fos-nfxov`). Check the file as `/sbin/init` is
checked, and its descriptor `/boot/manifests/consoled.toml` as the init's.
Refuse one without the other, and a service without an init
(`reason=raw_init`), or beside a pinned program (`reason=raw_program`).
Then run the two as [the pair](init.md) that `service=console` runs, from
the sealed bytes. No BOOT.CFG key adds a service to a sealed program or
replaces one.

The `FOS_SLOT:verified` line ends with `authority=validate init=withheld`,
`authority=execute init=sealed`, that and `service=sealed` for a slot with a
service or, for a [pinned
program](#a-pinned-linux-program-on-the-data-volume),
`authority=execute init=pinned` before `ok`. REL.01 refuses a
certificate signed by the fixture key and one signed by any other key on
every machine. While the loader embeds a root, four more cases are due:
- a granted disk whose sealed init exits 0;
- one whose sealed init has its first data byte inverted, so ready fails
  with `reason=loaded_status` and the program reports `status=6`. This
  proves the sealed copy ran;
- a granted disk whose sealed service serves each request of its sealed
  client once;
- one whose sealed service has its first data byte inverted. The console
  refuses its request, so the client exits 6. The loader's own service
  would have served it.

These cases need the owner's key on the machine; without it they did not
run.

### A pinned Linux program on the data volume

A slot bootfs may seal `/etc/program` instead of `/sbin/init`
(`fos-a5chj`). An ordinary program is larger than the archive has room for,
so its bytes stay on the ext4 DATA volume, which is writable and unsigned.
The slot pins which bytes may run, and with what arguments. The file is mode
r-- and one page. It holds `path=` with a relative path of at most 64 bytes,
then `sha256=` with 64 lower-case hex digits, then at most eight `arg=` lines
of printable ASCII, 256 bytes in all. The program's `argv` is the path with
`/data/` in front, where the zone has the volume (`fos-6e1q9`), and those
arguments; its environment is empty. Under a grant, a present but
malformed file fails the boot (`reason=raw_program`); it never falls back
to `/sbin/init`. Without a grant it is not read, and the linked program
runs.

Nucleus validates the program's first block as a static ELF, then reads the
file once, in order. Each block is hashed and the same buffer is staged into
the program's window. Compare the digest after the last block and before the
start, so bytes that were not hashed never run. Nothing keeps a whole copy
of the file.

A Linux program can start its own file again. For that the kernel keeps the
image that was staged and found right, without the stack, in an address space
where nothing runs (`LoadedStep::Keep`, `fos-atbv8`). The next start of the
same file with the same digest gets a fork of that space (`Kept`) and reads no
block of the file but the first. Nucleus forgets the image as soon as anything
writes to one of the file's blocks, and for good once the disk has failed. Then
the file is read and hashed as before. The kept image goes when the program
ends, or when a program needs memory and there is no other.

Each refusal ends at ready:
- `reason=loaded_file`: the file is missing or a read fails;
- `reason=loaded_elf`: not a loadable static program for this ISA, or a
  segment past the end of the file;
- `reason=loaded_span`: linked at an address outside the [fixed
  window](trap-and-user.md#a-program-linked-at-a-fixed-address);
- `reason=loaded_digest`: any byte differs from the pinned file;
- `reason=ext4_<feature>`: the volume needs a feature that the kernel does
  not implement.

The kernel uses an ext4 volume only if its incompatible features are exactly
`filetype` and `extents` and it has no journal (`fos-7tr81.1`). Any other is
refused before the first write, and a Linux program gets `EIO` for its files.
A volume with a read-only compatible feature other than `large_file` can be
read, and every change to it fails with `EROFS`. `ffsd` opens exactly the
volumes that the kernel would write; both are tested against
`crates/services/ffsd/tests/ext4_features.txt`.

A directory is read in full or not at all (`fos-9xdjs.3`). Lookup, create,
rename and remove look at every block, and `getdents64` reads the disk as the
program asks. The position of an open directory is a byte offset in it: `d_off`
is the offset after a record, and `lseek` takes it back. Each call begins with
the first record that starts at or after the position, so changes between calls
neither repeat nor hide another name. A directory does not grow: a new name
that fits in none of its blocks fails with `ENOSPC`. One with a hash index, more
than four extents, a hole or a damaged record fails with `EIO` in every call
that needs its names, and does not open. A path the kernel does not take
fails with `EINVAL`, not `ENOENT`; below `/data` that is one of more than 64
bytes or four levels, or with other characters than letters, digits, `.`, `_`
and `-`. The first refusal of either kind in a program's life leaves a
`linux_gap` record (kind 16) with the errno and the path in the audit log.
Refused `open` flags and socket options leave one too, and bytes that the disk
never took leave `write_lost` records ([system calls](trap-and-user.md)).

The program always runs under the Linux personality. A second line,
`FOS_SLOT:program arch=<isa> attempt=<attempt> path=<path> sha256=<digest>
ok`, names the file that the verified slot pins; the `FOS_PROC:exit` line is
what shows that it ran. REL.01 builds `examples/linux_hello.rs`, which uses
only the standard library, for `<isa>-unknown-linux-musl` and runs it from
these disks, among others:
- a granted one that runs it to exit 0 with exactly the expected output. It
  also talks TCP to the one service that QEMU's closed network holds for this
  disk: 300,000 bytes to a reader that starts late, the end of its side, and
  then an answer in two parts (`fos-p3cu`). It is refused on a port where
  nobody listens and at an address that no policy allows. Its file holds
  more than 2 MiB of numbers, and it makes a heap of more than 2 MiB from
  them, which must come all zero, then a second after it gives the first
  back (`fos-1njuo`);
- a granted one that runs its other half, because a guest that says nothing on
  the serial line for 20 seconds has failed. It
  lists a directory of three blocks with 202 names, and reads and removes three
  files on the way; the other names stay, and so does the directory
  (`fos-9xdjs.3`). Then it changes the directory's permissions 70 times
  (`fos-bsitw`). The disk must then hold exactly that, with an audit record for
  each change. It also sleeps while its children sleep or compute;
- a granted one on a disk that fails every write to the blocks of two files
  (`fos-9xdjs.1`). The program renames, removes and creates a file, syncs the
  directory, and then writes to the two: each `fsync` of the first fails with
  `EIO`, and it never syncs the second. The harness reads two disks offline:
  what a power cut at the first failed write would leave has the three changes
  to the directory, and the one at the end has the audit records that name
  both files with the lost range;
- a granted one whose children use up the memory of the machine
  (`fos-gmu0o.3.3`): the child that finds none ends by `SIGKILL`, with an
  audit record, and the others go on;
- one with a byte of its code inverted;
- one with half of the file;
- an ungranted one, where the linked program runs instead.

The test program is linked at 0x400000, as a distribution links its static
programs. A static PIE runs too, in the window that the loader's own program
uses.

[FRM.01, G0](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (`fos-hb9ap`, §§6.4, 21.3, 22.9, 31.5 and DEC-01 / DEC-02) defines the UEFI loader (`fos-boot`) hand-off contract, content-addressed signed image bundle format, `BootInfo` ownership and memory-map invariants, and fixed early-console marker grammar for both `x86_64` (4 KiB granule) and `aarch64` (4 KiB and 16 KiB granules).

The principal for this contract is the early boot chain prior to Frame initialization; `fos-boot` has no post-handoff execution lifetime. This G0 readiness increment specifies the `BootInfo` wire layout, overlap and alignment rejections, signed fixture verification, and marker grammar before guest startup. It excludes production slot-switching (`STA.08`), hardware TPM unsealing (`SEC.06`), and live QEMU kernel bring-up (`FRM.02`, `FRM.03`, `LAB.06`).

## BSP entry into Nucleus

After the Frame timer and physical frame checks, the EFI build calls the linked
Nucleus code with interrupts masked. Frame owns the timer and two disjoint
kernel stacks. Each worker owns four writable, non-executable pages with an
unmapped page immediately below. Check the exact fault address and translation
syndrome independently for each guard before dispatch. Reject any overlap
between the allocator's free pages and the stacks, guards or heap metadata.
Before the root switch, select 64 consecutive conventional RAM pages with
supervisor-only, writable, non-executable identity mappings. After the
two full census passes, claim that exact span from the live frame bitmap.
Exclude it from the budget passed to Nucleus. Use the [FRM.04 slab
allocator](memory.md) and whole-page runs there. Refuse missing or fragmented
storage. Require real slab activity, an empty heap after magazine drain,
scrubbed pages and full frame restoration before reporting
`heap=64 slab=1 reclaimed=64`. An incomplete drain cannot return backing
pages or publish readiness.

Initialize the real root region, its handle table and a CPU-local run queue.
Charge a bounded CPU grant and bind the memory limit to the frame census.
Dispatch two equal priority kernel workers. A worker returns to the scheduler
at a bounded checkpoint after one delivered timer interrupt, preserving its
private stack across turns. Use the next scheduler deadline as logical time
until FRM.06 supplies calibrated elapsed time. The region tree that owns the
mailbox goes by the same clock: after each timer interrupt the kernel passes the
scheduler's time on to it. The scheduler asks no tree, because only the root has
timers here and it does not close. Before dispatch, arm four root one-shots
on CPU 0, one at each successive slice end. The first deadline must be visible
before any thread has a slice. Then arm a root periodic timer keyed by zero
with first deadline, interval and slack each half a slice. Coalesce both
half-slice edges at each one-shot without adding a hardware tick. Require an
empty port before each interrupt. After the deferred tick, require the region
clock to equal the deadline. Consume exactly two SIGNALLED packets in order.
The periodic packet must carry both edges and the second edge's sequence.
The one-shot must have its deadline as key, the next sequence number and one
edge. Reject any remaining packet. On the fourth turn check that the next
half-slice wake is visible, then cancel it. Count a turn only after these checks. Thus
`turns=4` counts confirmed worker turns while `ticks=4` counts Frame deliveries.
A supervised restart takes one more, so it alone reports `ticks=5` (`fos-u1uu5`).
Require two turns per worker, correct object readback, balanced charges and
an idle queue without a pending deadline after both exits. Refuse a lost or
duplicate tick, a missing, extra or misidentified packet, lost stack state,
budget failure or any result other than a stale handle on read after release.
Include this evidence in the terminal ready marker. After the integer workers
exit, both guests run the [FRM.08 user program](trap-and-user.md) on a
third scheduler thread. Fund a child region before scheduling that thread
or entering user mode. Reserve two memory units for the two concurrent handles.
Move the mailbox into the first process's own two-slot table with READ and
DUPLICATE alone, leaving its object at the root. Require a stale source,
successful user-table readback and a refused write for the same handle bits.
Require `table=1` after both entries have been released and the scope has closed.
Require the isolation fault and yield. The guest must duplicate the entry
with READ alone, replace the copy with a rights-free entry in the full
table, receive BAD_HANDLE on the old copy, close the replacement, close
the original and receive BAD_HANDLE on retry before exit.
Require `calls=8 dup=1 replace=1 closed=2 stale=2` and an idle queue
after exit. Only then may the supervisor request cancellation of the empty
child scope, drain, finalize and close it. Keep the scheduler bound to the
process tree throughout these steps. Before releasing the scheduler, require
no remaining child timers or unread signals, refusal of a new child timer
and no pending CPU deadline. The thread exited successfully.
The child records the explicit cancellation. Require one tombstone, one
matching close event, no live handle or pending obligation, a refused
post-close debit and exactly one live region before reporting `retired=1`.
Without user entry Nucleus releases the mailbox itself. FRM.08 owns general
register migration and arbitrary interrupted contexts.
This path never executes an ESP payload or grants the public G0 key authority.

## Objects and transitions

1. **Signed Boot Bundle (`BootFixture` / `BootManifest`):** Owned by `fos-boot` during firmware boot services. Contains a versioned header, architecture tag (`x86_64` or `aarch64`), slot identity and trial counter, statically linked position-independent ELF64 kernel payload, early `bootfs` payload, `BootInfo` handoff structure, and a domain-separated manifest signature over the SHA-256 digests of the kernel, `bootfs`, and `BootInfo`.
   - *Precondition:* Firmware loads candidate bundle bytes into loader-owned memory.
   - *Linearization point:* Manifest signature verification succeeds and every payload digest matches its declared SHA-256 before `ExitBootServices` or kernel entry.
   - *Terminal state:* Either `VerifiedHandoff` (loader transfers control to Frame entry with immutable `BootInfo`) or `Refused` (loader prints `FOS_BOOT:loader ... fail` and halts without invoking the kernel).
   - *Recovery path:* On refusal, firmware remains in control or falls back to the committed slot once `STA.08` lands; no kernel code executes from an unverified payload.

   **Initial ELF load profile for both 4 KiB guests.** Follow the [ELF64 program header layout](https://gabi.xinuos.com/elf/07-pheader.html). Accept little-endian System V `ET_DYN` for the target ISA with 1–64 program headers. Support self-contained images that need no interpreter, runtime relocations or TLS. Require ascending, page-disjoint `PT_LOAD` segments starting at virtual base zero, power-of-two alignment of at least 4096, congruent file and virtual offsets, and only R, RX or RW permissions. Bound the file and occupied span by the bootstrap window. Permit null entries, a read-only program table descriptor and a non-executable GNU stack declaration. Require a file-backed executable entry outside the headers, with a complete aligned instruction on Arm.

   Validate the whole layout before changing destination memory. Clear the staging span including gaps and zero-fill tails, then copy file bytes. Only the declared page ranges may be mapped, with their recorded permissions. `fos-boot --inspect-kernel <path>` exercises this in host data memory. Neither a valid layout nor a G0 test signature authorizes execution. Stage-1 requires independent manifest and slot checks before installing mappings or transferring control.

2. **`BootInfo` Handoff Record:** Owned by `fos-boot` until `ExitBootServices`, then transferred immutably to Frame (`fos-frame-*`) and exposed read-only to Nucleus. Every physical memory extent in `BootInfo.memory_map` declares `(base, len, kind)` with explicit ownership: `Usable` (allocatable by the frame allocator), `Reserved` (firmware/platform owned, never allocated), `Kernel` (immutable kernel image mapping), `Bootfs` (read-only early bootfs archive), `LoaderTransfer` (protected non-DMA `NO_DUMP` transfer page outside general `BootInfo` for journal authenticator material), `Acpi` (ACPI/DTB tables), or `Mmio` (device registers).
   - *Precondition:* Every extent has non-zero length, granule alignment (`4096` on `x86_64`; `4096` or `16384` on `aarch64`), no `u64` address wrap (`base + len <= 2^64`), pairwise disjointness (no overlap between any two ranges, especially between `Reserved`/`Kernel`/`Bootfs`/`LoaderTransfer` and `Usable`), and valid firmware handoff pointer (`acpi_rsdp != 0` on `x86_64`, `dtb_ptr != 0` on `aarch64`).
   - Each image has exactly one extent matching its header span. Exactly one `LoaderTransfer` extent reserves one page at the selected granule and carries `NO_DUMP`. Its descriptor identifies the reservation. The authenticator bytes stay outside the record. Reject extra owners even if their ranges are disjoint.
   - *Linearization point:* `BootInfo` structural validation completes cleanly before any range is handed to the frame allocator.
   - *Terminal state:* `Accepted` (handed to Frame allocator) or `Rejected` (halted with typed refusal code).

3. **Bootstrap physical memory (§6.2).** On a stale EFI map key discard that snapshot. Only the map from the successful exit may supply physical frames. Validate version, stride, size, page alignment, arithmetic and all descriptor pairs before admitting any page. Keep the final map separate from the signed test fixture. Treat holes, loader and firmware pages, device memory, runtime and persistent ranges as unavailable. Only conventional write-back RAM inside the first 512 MiB of the early RAM mapping is eligible. Exclude the first MiB on x86. Defer the rest until the general allocator and topology are available.

   Refuse a map that offers any byte of the loaded PE image, live map buffer or runtime service table as free. Check these against their actual addresses independently of the descriptor types supplied by firmware.

   The loader refuses an image of more than 8 MiB (`MOST_IMAGE_BYTES` of each architecture's Frame crate) before it reads the boot disk, with `reason=image_too_large`, wherever the firmware has put it (`fos-a5lit`). Text, the stack guards, the hand-over pages, the pages for the first user program's data and the guards of the thread stacks need 4 KiB leaves of their own. All of them lie in the image. The early map holds five tables for them. Each covers one 2 MiB block, and an image of 8 MiB that begins at any page lies in at most five. With three tables on aarch64 and nothing that compared them with the image, a kernel whose pages of this kind spanned 4.3 MiB booted on some of FRM.03's machines and stopped at `reason=thread_guard` on the others. Rejected: to refuse only where the tables do not suffice, because the same build would then boot on one machine and not on the next. Also rejected: to take the tables from the frame pool, because the first map would then depend on an allocation although the number is known when the image is built. Whoever makes the image larger than this raises `EARLY_SPLITS`.

   The map buffer and the frame bitmap live in the loaded image, not on the firmware's stack. EDK2 gives the loader 128 KiB of stack with a guard page below, and crossing it hangs the boot before the loader line (`fos-tk1b9`). Discovery and the exit borrow the one map buffer in turn, and a nested borrow is refused. The bitmap's slot is filled once at the exit and then belongs to Frame. Before any boot, FRM.03 refuses an aarch64 image whose static worst case below its PE entry point exceeds 96 KiB, or that it cannot bound because of recursion or a register-sized stack adjustment (`frame_evidence.stack_depth`). FRM.02 does the same for an x86_64 image (`frame_evidence.stack_depth_x86`), and also refuses reachable code it cannot decode. The other 32 KiB is for firmware services and the indirect calls that the bound does not follow. The ACPI topology tables are parsed into the slot that keeps them, so the boot path holds one copy of each (`fos-i12zh`).

   The boot CPU owns a fixed bitmap for untyped 4 KiB frames. Each allocation removes one free bit and issues one non-copyable owner. Returning the owner restores that bit. The bootstrap census after paging and timer setup must exhaust the pool twice, reject an extra allocation each time and restore the exact initial bitmap. Report the number of eligible frames and the number restored after the second pass in `ready`. This tests physical page ownership only. It grants no access to page contents, device memory or stale translations.

4. **Early-Console Marker Stream (`FOS_BOOT`):** Owned by the running boot stage on the early serial console and judged externally by `LAB.06`.
   - Capture the guest's serial bytes independently of the host reader's scheduling. Keep stderr separate. On timeout, judge only bytes actually captured before the guest was stopped, under the same deadline. Never fill in a missing byte or retry a damaged stream as a pass.
   - *Grammar:* `FOS_BOOT:<stage> arch=<x86_64|aarch64> attempt=<id> [<key=value>...] <ok|fail>`
   - A line holds at most 384 bytes, except `ready`, which holds 512. The widest `ready` record has a 64-byte attempt, six-digit frame counts, a 16 KiB granule and, when BOOT.CFG names the lab ports, a failed TCP echo with the longest probe reason next to a served page. It needs about 444 bytes, so at least 64 stay free; FRM.02 and FRM.03 unit tests check that margin (`fos-a5cnf`). Only `ready` gets the larger buffer, because the loader keeps dozens of lines on EDK2's bounded stack. A line that does not fit is never dropped: Frame prints the stage's `reason=marker_overflow fail` instead (`fos-lbmwn`).
   - *Ordered G0 stages:* `loader` -> `handoff` -> `mmu` -> `trap` -> `timer` -> `ready`. Every mandatory stage must emit `ok` in strict order for the single matching boot attempt and architecture before the host judge may accept the boot.
   - Report `deferred_while_masked=1` only after observing a fresh pending x2APIC timer vector or an expired, enabled Arm physical timer with its output unmasked while CPU interrupts remain masked. Require zero handler entries before unmasking and exactly one afterwards. A polling timeout fails the timer stage.
   - Exclude the whole Frame-owned handoff from the bootstrap pool before switching roots. After the unmapped guard read and before timer setup, try to invert the first byte of each of the four pages with a supervisor store. Require one additional trap per store with the exact PC and page address, a present supervisor write fault on x86 (error 3) or same-EL level-3 write permission abort on Arm (DFSC 15), and the original byte on readback. A missing translation cannot satisfy this check. Record `info_write_fault=1`, the architecture syndrome, `info_unchanged=1` and the observed count `protected=4` in the trap marker. A successful store or mismatched evidence stops boot.
   - On the Arm QEMU profile, check the full 2 KiB vector table against the new EL1 translation tables before installing them. Require an aligned, identity-mapped, EL1-only executable, read-only page and verify VBAR readback. The `probe_unmapped_vectors` control proposes the unmapped guard page as a replacement vector base. Refuse at `trap` without installing it or starting a timer. Compare the observed PL011, GIC, PSCI and timer resources across ACPI and DT boots.
   - Both QEMU loaders can exercise the FRM.01 v1 `BootInfo` parser on an ESP fixture before exiting boot services. The probe accepts at most one FAT sector and requires slot and trial zero. Check the ISA, spans, ownership, protected transfer page and firmware pointer as above. Never follow fixture addresses.
   - Frame copies the validated probe into its own aligned 4 KiB page and clears the remaining bytes. This is separate from the journal transfer page. Before switching CR3 or TTBR0, walk the proposed tables to check the live stack, arguments and input spans, and require an identity-mapped supervisor-only read-only non-executable page for the copy. After switching, check the active root, stack pointer, copy and padding. The MMU marker reports `bootinfo_ro=1` and the byte count. With the probe disabled the page is still protected and empty. This covers only the Frame copy. The EFI input buffer is scratch, and production signed payload admission and allocator handoff require separate evidence.
   - When `probe_boot_info=1`, the loader verifies the detached Ed25519 signatures in `\EFI\FOS\BOOT.SIG` before leaving firmware. The staging manifest has a 176-byte message and a 64-byte signature followed by the certificate and slot statement above. Require `BOOTINFO.BIN` and `KERNEL.ELF` to fit in 512 bytes each and `BOOTFS.BIN` to contain exactly two 4 KiB pages. Both payload digests and their page-rounded spans must agree with BootInfo. Report `probe_signature=1 probe_chain=1` only after verification. The older `FOS-G0-PROBE-V1\0` format with a 112-byte message and a header-only ELF remains a host test vector. Neither it nor the Python HMAC model satisfies the guest staging contract.
   - Use one aligned loader scratch page for the actual configuration and detached signature reads. Scrub the entire page on success and refusal before reusing it. After firmware exit, Frame must check the page is clear and excluded from the final free pool before reporting `transfer_wiped=1`. This measures loader scratch only. Journal key custody and its protected transfer page still require STA.08 and SEC.06.
   - Only an absent optional BOOT.CFG selects defaults. Reject unreadable, oversized and duplicate settings. Reject an x86 granule other than 4096. Reject incomplete Arm interrupt resources before configuring the GIC and never substitute a different controller or guess the CPU interface.
   - `probe_loaded=wx|entry|trap|kernel|status` makes the loader run a defective copy of its loaded program instead of the program itself (`fos-bx7y4`, [trap-and-user.md](trap-and-user.md)). Nucleus and Frame get only the bytes. `kernel` reads a page that only the kernel's root has (`fos-gmu0o.3.3`). x86_64 also takes `divide`, a division by zero (`fos-yyv4z`). Every value fails the boot at `ready`, and any other value is refused like a malformed setting.
   - `supervise=restart` makes Nucleus kill the loaded program at its first yield, check that its authority died with its region, and then run a fresh load of it to its exit (`fos-lbmwn`, [trap-and-user.md](trap-and-user.md)). Any other value is refused like a malformed setting.
   - `service=console|crash-received|crash-dispatched|suspend-received` runs the loader's linked client in place of its loaded program, beside a linked console service that `init` supervises (`fos-nfxov`, [trap-and-user.md](trap-and-user.md), [init.md](init.md)). The crash values stop the service's first run at a planned point, and `suspend-received` suspends it at one and later resumes it. The key is refused alongside `supervise`, `personality=linux` or `probe_loaded`, and with a sealed program the boot fails at `ready` with `reason=loaded_pair`, since a setting on the ESP never stands in for a verified executable. Any other value is refused like a malformed setting.
   - On Arm, ACPI may omit MCFG. If supplied, require a single table and validate the complete ECAM allocation list with FRM.10. Translate each bus-zero base to the first mapped bus before checking physical overlap. Reject empty, wrapping or ambiguous windows before publishing any. Discovery gives Frame addresses only. It grants no configuration access, bus mastering or DMA authority.
   - The early identity tables represent one contiguous executable interval in the loader's own PE image. Require the executable sections to occupy adjacent, ordered, page-aligned ranges outside the header. Reject gaps, overlaps and any non-executable section sharing one of those pages. Inspect only the first header page in both EFI and the host inspector.
   - Resolve Arm ACPI and DT descriptions before exiting boot services. Each header and full table must fit inside one readable descriptor in the live EFI map. ACPI roots and children require ACPI reclaim or NVS memory. Only the installed DT blob at its exact configuration-table address may also use boot-services data. QEMU EDK2 reported type 4 there and type 9 for the ACPI root in the separate ACPI boot. A checksum cannot establish that an address is mapped. Bound the XSDT traversal and reject a malformed supplied description even if another source parses. Pass decoded resources to Frame and discard all borrowed table slices before the next firmware call. Check PL011 and GIC register spans against the sizes advertised by firmware before enabling interrupts.
   - LAB.06 uses a separate `lab-stall` EFI build for the observed-hang control. Only this build stops after emitting the matching loader marker with `fault=stall_after_loader`. The host must observe this marker, a deadline and no further progress. An unobserved guest is unrun. A nonzero QEMU exit after successful markers is a failure.

## Invariants

- **FOS-INV-01** (structural memory safety): `BootInfo` validation, manifest parsing, and digest checking are implemented in safe code; no untrusted extent is dereferenced before alignment, bounds, and disjointness checks succeed. Enforced at loader validation and verified independently by `fos-fuzz` (`LAB.09`) and `scripts/check_frm01.py`.
- **FOS-INV-11** (W^X): Kernel segments and `Bootfs` extents are disjoint from writable `Usable` memory and from each other; no range may be simultaneously claimed as executable image and allocatable heap. Enforced by `BootInfo` disjointness checks and `FRM.02`/`FRM.03` page-table setup.
- **FOS-INV-22** (content-addressed signed artifacts): Every executed kernel and early `bootfs` payload is content-addressed by SHA-256 and verified against a signed manifest before execution. Enforced at the loader boundary (`fos-boot`) and tested by the `fos-51l` 1-byte tamper matrix on both architectures.
- **FOS-INV-26** (monotone anti-rollback and slot integrity): Slot identity and trial counter are carried inside the measured `BootInfo` handoff and protected transfer page; slot substitution invalidates the manifest binding. Full multi-slot transitions are enforced at G3 under `STA.08`.

## Failures

- **Refusal:** Any bad magic, unsupported version, unsupported ISA/granule combination (such as 16 KiB on `x86_64`), truncation, trailing garbage, arithmetic overflow, unaligned extent, overlapping `Reserved`/`Usable` ranges, missing firmware pointer, invalid signature, or 1-byte kernel/bootfs/manifest tamper yields a typed refusal before allocator handoff or kernel entry.
- **Cancellation and interruption:** Pre-handoff firmware execution is single-shot and non-preemptible; an interrupted or timed-out boot under QEMU (`LAB.06`) never counts as success.
- **Ambiguity and retry:** A malformed mandatory marker followed by an apparent `ok` line is rejected as a failed boot. Missing boot images or unavailable QEMU runners report `did not run` (exit `2`), distinct from a started guest that fails or hangs (exit `1`). Entropy seeds and protected loader transfer pages are never logged in stdout, stderr, or replay commands.

## Nerve interface

`FRM.01` runs prior to kernel and service startup and exposes no live Nerve service endpoint at G0. Future R0 boot-attestation inspection surfaces (owned by `init` / `witnessd` at G2) will expose read-only verified digests, architecture, slot identity, trial counter, and granule size without disclosing entropy seeds or protected loader transfer key material.

## Lab scenarios

Run `python3 -IB scripts/test_frm01_e2e.py --unit -v` and `python3 -IB scripts/test_frm01_e2e.py` for the `FRM.01` G0 readiness controls (`fos-ytk`, `fos-51l`, `fos-5qk`):

1. **Valid `BootInfo` round-trip (`fos-ytk`):** Encode, decode, and validate valid `BootInfo` layouts for `x86_64` (4 KiB) and `aarch64` (4 KiB and 16 KiB). Expect exact round-trip equality and pass.
2. **Hostile `BootInfo` negative controls (`fos-ytk`):** Inject overlapping `Reserved` and `Usable` extents, arithmetic overflow, unaligned extents, truncation, missing ACPI/DTB pointer, and invalid `x86_64` 16 KiB granule. Expect typed refusal before allocator handoff on every control.
3. **Signed fixture and 1-byte tamper matrix (`fos-51l`):** Validate unchanged signed fixtures for both `x86_64` and `aarch64`, then flip 1 covered byte independently in the kernel payload, `bootfs` payload, manifest bytes, and signature bytes, plus cross-ISA substitution. Expect rejection at the loader boundary for every tamper control.
4. **Evidence boundary:** All `FRM.01` readiness runs are tagged `Simulated+Static` and never claim live QEMU guest execution (`FRM.02`/`FRM.03`) or production hardware signing keys; `--lane full-qemu` returns exit `2` (`did-not-run`) until real QEMU integration runs.

## Open questions

- **Hardware TPM unseal and production signing key custody:** Owner-decided under §22.9 and `SEC.06`; safe G0 default uses domain-separated test fixture keys explicitly tagged non-production and never writes real secrets into `BootInfo`.
- **Slot switching policy:** Safe G0 default pins slot `0` with trial counter `0` until `STA.08` lands at G3.
