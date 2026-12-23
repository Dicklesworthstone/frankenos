/**
 * One recorded session with the kernel's console: x86_64 under QEMU, 2026-12-21, run
 * desk-858aa52e90e0. The replies are copied from its console log. The guest does not echo what is
 * typed, so the commands are the ones that produce each reply, and `inspect` is shortened here.
 * Since then `atlas 2` also says which records it knows. Its reply is the one of run
 * desk-33c23ed8edb1 (x86_64, 2026-12-23), whose log holds the same seven records.
 */
export interface Line {
  cmd: string;
  /** What this step shows, in a few words. */
  note: string;
  out: string[];
}

export const run = { id: "desk-858aa52e90e0", date: "2026-12-21", arch: "x86_64" };

export const banner = [
  "F R A N K E N O S    /    x86_64    /    Graft",
  "--------------------------------------------------------",
];

export const session: Line[] = [
  {
    cmd: "run primes 10000",
    note: "A Linux program runs and exits",
    out: ["exec pid=5 exit=0 primes through=10000 count=1229"],
  },
  {
    cmd: "start",
    note: "A service gets 4 KiB of an 8 KiB budget",
    out: ["service id=1 ready=true pids=[6]", "stages=1/2 links=0 reserved=4096/8192 bytes"],
  },
  { cmd: "ping 42", note: "Generation 1 answers", out: ["reply id/value=1 1345 input=42"] },
  {
    cmd: "restart",
    note: "The old process is gone before the new one starts",
    out: [
      "reaped pid=6 signal=9 code=-1",
      "stop id=1 refunded=4096 live=0 links=0 reserved=0",
      "service id=2 ready=true pids=[7]",
      "stages=1/2 links=0 reserved=4096/8192 bytes",
    ],
  },
  { cmd: "ping 42", note: "Generation 2 answers, with a different value", out: ["reply id/value=2 1346 input=42"] },
  {
    cmd: "tree",
    note: "Two piped workers fill the budget",
    out: ["tree id=3 ready=true pids=[8, 9]", "stages=2/2 links=1 reserved=8192/8192 bytes"],
  },
  {
    cmd: "cancel",
    note: "Both are reaped and every byte comes back",
    out: [
      "reaped pid=8 signal=9 code=-1",
      "reaped pid=9 signal=0 code=0",
      "cancel id=3 refunded=8192 live=0 links=0 reserved=0",
    ],
  },
  {
    cmd: "stop",
    note: "Nothing is left running",
    out: ["reaped pid=7 signal=9 code=-1", "stop id=2 refunded=4096 live=0 links=0 reserved=0"],
  },
  {
    cmd: "witness",
    note: "The kernel’s own record of the session",
    out: [
      "seq=1 kind=ext4_mkdir dec=ALLOW out=0 target=service-1 hash=399ec7adf796f4bf",
      "seq=2 kind=ext4_mkdir dec=ALLOW out=0 target=stop-1 hash=dc7aba788aad0266",
      "seq=3 kind=ext4_mkdir dec=ALLOW out=0 target=service-2 hash=37e4ff016d0b1e37",
      "seq=4 kind=ext4_mkdir dec=ALLOW out=0 target=tree-3 hash=1a41ea92d2d17206",
      "seq=5 kind=ext4_mkdir dec=ALLOW out=0 target=cancel-3 hash=e57dce54af772544",
      "seq=6 kind=ext4_mkdir dec=ALLOW out=0 target=stop-2 hash=b89723f90c627f08",
      "witness matched=6 scope=retained",
    ],
  },
  {
    cmd: "atlas 2",
    note: "Ask for the state as it was after event 2",
    out: ["OK atlas seq=6 from=1 cut=2 history=complete scope=z1:l0 visible=2 scanned=2 digest=d8d6209a5d95ffc1 replay=1"],
  },
];

export interface LogRecord {
  seq: number;
  /** 2 is a directory made on the ext4 disk, 14 an Atlas query. */
  kind: number;
  target: string;
  hash: string;
  what: string;
}
export const records: LogRecord[] = [
  { seq: 1, kind: 2, target: "service-1", hash: "399ec7adf796f4bf", what: "First service started" },
  { seq: 2, kind: 2, target: "stop-1", hash: "dc7aba788aad0266", what: "It was stopped" },
  { seq: 3, kind: 2, target: "service-2", hash: "37e4ff016d0b1e37", what: "Its replacement started" },
  { seq: 4, kind: 2, target: "tree-3", hash: "1a41ea92d2d17206", what: "Two workers joined" },
  { seq: 5, kind: 2, target: "cancel-3", hash: "e57dce54af772544", what: "Both were cancelled" },
  { seq: 6, kind: 2, target: "stop-2", hash: "b89723f90c627f08", what: "The replacement stopped" },
  { seq: 7, kind: 14, target: "atlas:z1:l0", hash: "d308b482bc4a0001", what: "The history was queried" },
];
