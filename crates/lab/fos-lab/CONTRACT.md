# fos-lab

This safe development tool runs the [seam campaign](../../../docs/spec/seam.md) using fos-reference and a simulated clock. The host operator owns its memory and CPU. The only I/O of the command binaries is reading a replay on stdin and writing results or errors to stdout or stderr. No OS authority or external effects are modeled beyond the simulated account.

The cooperative CPU executor runs trusted callbacks on scoped host threads. Its channels carry the execution token, virtual time and turn completion. All modeled waits yield to the executor. No callback may wait for a physical peer, retain the execution token indefinitely or use a host clock for a decision. Invalid scripts stop the run and release parked workers.

Freeze an input schedule, run each step and stop on the first contract violation. Test cancellation and cleanup as explicit operations. A fresh invocation starts from an empty world. Keep the emitted trace to replay. Simulated evidence covers selected FOS-INV-02 through -07 and -09 properties. It cannot qualify Nucleus, a backend or hardware.
