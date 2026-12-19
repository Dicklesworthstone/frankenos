# One fault with a known value in every register, for scripts/probe_linux_constants.py, which holds these bytes
# as SIGNAL_CODE["x86_64"] and runs them on Linux: `clang --target=x86_64-unknown-linux-gnu -c`, up to `end` and
# the three offsets after it.
#
# shoot(cells) loads the registers from `cells` and faults at `site`. `handler` records its arguments and its
# stack pointer, and copies the frame it found. Then it jumps `back`, or, if the cells name a place in the frame
# to add to, makes that change and one exclusive-or and returns through `restorer`, after which the registers
# are stored again. The stack pointer at `site` has bit 8 set, so that the probe may clear it.
#
# cells, in bytes: 0 registers, 248 caller's SP, 256 place and 264 addend, 272 place and 280 mask, 288 flags
# before and 296 after, 320 the handler's arguments and SP, 352 SP at `site`, 512 registers
# after, 1024 floating-point state before and 1536 after, 2048 the frame.
.intel_syntax noprefix
.text
.globl _start
_start:
shoot:
  push rbx
  push rbp
  push r12
  push r13
  push r14
  push r15
  mov [rip + slot], rdi
  mov [rdi + 248], rsp
  sub rsp, 1024
  and rsp, -1024
  or rsp, 256
  mov [rdi + 352], rsp
  fxrstor64 [rdi + 1024]
  stc
  pushfq
  pop rax
  mov [rdi + 288], rax
  mov rax, [rdi]
  mov rcx, [rdi + 8]
  mov rdx, [rdi + 16]
  mov rbx, [rdi + 24]
  mov rbp, [rdi + 40]
  mov rsi, [rdi + 48]
  mov r8, [rdi + 64]
  mov r9, [rdi + 72]
  mov r10, [rdi + 80]
  mov r11, [rdi + 88]
  mov r12, [rdi + 96]
  mov r13, [rdi + 104]
  mov r14, [rdi + 112]
  mov r15, [rdi + 120]
  mov rdi, [rdi + 56]
site:
  ud2
  push rax
  mov rax, [rip + slot]
  mov [rax + 520], rcx
  mov [rax + 528], rdx
  mov [rax + 536], rbx
  mov [rax + 552], rbp
  mov [rax + 560], rsi
  mov [rax + 568], rdi
  mov [rax + 576], r8
  mov [rax + 584], r9
  mov [rax + 592], r10
  mov [rax + 600], r11
  mov [rax + 608], r12
  mov [rax + 616], r13
  mov [rax + 624], r14
  mov [rax + 632], r15
  pop rcx
  mov [rax + 512], rcx
  mov [rax + 544], rsp
  pushfq
  pop rcx
  mov [rax + 296], rcx
  fxsave64 [rax + 1536]
back:
  mov rdi, [rip + slot]
  mov rsp, [rdi + 248]
  cld
  pop r15
  pop r14
  pop r13
  pop r12
  pop rbp
  pop rbx
  ret
handler:
  mov r11, [rip + slot]
  mov [r11 + 320], rdi
  mov [r11 + 328], rsi
  mov [r11 + 336], rdx
  mov [r11 + 344], rsp
  mov rsi, rsp
  lea rdi, [r11 + 2048]
  mov ecx, 640
  cld
  rep movsq
  mov rcx, [r11 + 256]
  test rcx, rcx
  jz back
  mov rax, [r11 + 264]
  add [rsp + rcx], rax
  mov rcx, [r11 + 272]
  mov rax, [r11 + 280]
  xor [rsp + rcx], rax
  ret
restorer:
  mov rax, [rip + slot + 8]
  syscall
end:
  .quad site - shoot
  .quad handler - shoot
  .quad restorer - shoot
.balign 4096, 0
slot:
  .quad 0
  .quad 0
