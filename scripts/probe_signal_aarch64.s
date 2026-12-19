# One fault with a known value in every register, for scripts/probe_linux_constants.py, which holds these bytes
# as SIGNAL_CODE["aarch64"] and runs them on Linux: `clang --target=aarch64-unknown-linux-gnu -c`, up to `end` and
# the three offsets after it.
#
# shoot(cells) loads the registers from `cells` and faults at `site`. `handler` records its arguments and its
# stack pointer, and copies the frame it found. Then it jumps `back`, or, if the cells name a place in the frame
# to add to, makes that change and one exclusive-or and returns through `restorer`, after which the registers
# are stored again. The stack pointer at `site` has bit 8 set, so that the probe may clear it.
#
# cells, in bytes: 0 registers, 248 caller's SP, 256 place and 264 addend, 272 place and 280 mask, 288 flags
# before and 296 after, 304 FPSR and 312 FPCR, 320 the handler's arguments and SP, 352 SP at `site`, 512 registers
# after, 1024 floating-point state before and 1536 after, 2048 the frame.
.text
.globl _start
_start:
shoot:
  stp x29, x30, [sp, #-160]!
  stp x19, x20, [sp, #16]
  stp x21, x22, [sp, #32]
  stp x23, x24, [sp, #48]
  stp x25, x26, [sp, #64]
  stp x27, x28, [sp, #80]
  stp d8, d9, [sp, #96]
  stp d10, d11, [sp, #112]
  stp d12, d13, [sp, #128]
  stp d14, d15, [sp, #144]
  adr x9, slot
  str x0, [x9]
  mov x10, sp
  str x10, [x0, #248]
  sub x10, x10, #1024
  and x10, x10, #-1024
  orr x10, x10, #256
  str x10, [x0, #352]
  mov sp, x10
  add x9, x0, #1024
  ldp q0, q1, [x9], #32
  ldp q2, q3, [x9], #32
  ldp q4, q5, [x9], #32
  ldp q6, q7, [x9], #32
  ldp q8, q9, [x9], #32
  ldp q10, q11, [x9], #32
  ldp q12, q13, [x9], #32
  ldp q14, q15, [x9], #32
  ldp q16, q17, [x9], #32
  ldp q18, q19, [x9], #32
  ldp q20, q21, [x9], #32
  ldp q22, q23, [x9], #32
  ldp q24, q25, [x9], #32
  ldp q26, q27, [x9], #32
  ldp q28, q29, [x9], #32
  ldp q30, q31, [x9], #32
  ldr x9, [x0, #304]
  msr fpsr, x9
  ldr x9, [x0, #312]
  msr fpcr, x9
  mov x9, #0x20000000
  msr nzcv, x9
  mrs x9, nzcv
  str x9, [x0, #288]
  ldp x1, x2, [x0, #8]
  ldp x3, x4, [x0, #24]
  ldp x5, x6, [x0, #40]
  ldp x7, x8, [x0, #56]
  ldp x9, x10, [x0, #72]
  ldp x11, x12, [x0, #88]
  ldp x13, x14, [x0, #104]
  ldp x15, x16, [x0, #120]
  ldp x17, x18, [x0, #136]
  ldp x19, x20, [x0, #152]
  ldp x21, x22, [x0, #168]
  ldp x23, x24, [x0, #184]
  ldp x25, x26, [x0, #200]
  ldp x27, x28, [x0, #216]
  ldp x29, x30, [x0, #232]
  ldr x0, [x0]
site:
  .inst 0
  stp x0, x1, [sp, #-16]!
  ldr x0, slot
  add x1, x0, #512
  stp x2, x3, [x1, #16]
  stp x4, x5, [x1, #32]
  stp x6, x7, [x1, #48]
  stp x8, x9, [x1, #64]
  stp x10, x11, [x1, #80]
  stp x12, x13, [x1, #96]
  stp x14, x15, [x1, #112]
  stp x16, x17, [x1, #128]
  stp x18, x19, [x1, #144]
  stp x20, x21, [x1, #160]
  stp x22, x23, [x1, #176]
  stp x24, x25, [x1, #192]
  stp x26, x27, [x1, #208]
  stp x28, x29, [x1, #224]
  str x30, [x1, #240]
  ldp x2, x3, [sp], #16
  stp x2, x3, [x1]
  mov x2, sp
  str x2, [x1, #248]
  mrs x2, nzcv
  str x2, [x0, #296]
  add x1, x0, #1536
  stp q0, q1, [x1]
back:
  ldr x0, slot
  ldr x9, [x0, #248]
  mov sp, x9
  msr fpcr, xzr
  msr fpsr, xzr
  ldp x19, x20, [sp, #16]
  ldp x21, x22, [sp, #32]
  ldp x23, x24, [sp, #48]
  ldp x25, x26, [sp, #64]
  ldp x27, x28, [sp, #80]
  ldp d8, d9, [sp, #96]
  ldp d10, d11, [sp, #112]
  ldp d12, d13, [sp, #128]
  ldp d14, d15, [sp, #144]
  ldp x29, x30, [sp], #160
  ret
handler:
  ldr x9, slot
  stp x0, x1, [x9, #320]
  mov x10, sp
  stp x2, x10, [x9, #336]
  mov x11, sp
  add x12, x9, #2048
  mov x13, #640
1:
  ldr x14, [x11], #8
  str x14, [x12], #8
  subs x13, x13, #1
  b.ne 1b
  ldp x11, x13, [x9, #256]
  cbz x11, back
  ldr x12, [sp, x11]
  add x12, x12, x13
  str x12, [sp, x11]
  ldp x11, x13, [x9, #272]
  ldr x12, [sp, x11]
  eor x12, x12, x13
  str x12, [sp, x11]
  ret
restorer:
  ldr x8, slot + 8
  svc #0
end:
  .quad site - shoot
  .quad handler - shoot
  .quad restorer - shoot
.balign 4096, 0
slot:
  .quad 0
  .quad 0
