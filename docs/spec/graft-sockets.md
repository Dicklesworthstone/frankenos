# Graft G1 socket syscalls, half-close, and fragmented TCP/HTTP clients

## Scope

This specification covers work item `GFT.07`, design decision `DEC-14`, and first gate `G1` under [the plan](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md) (§14, §13, Appendix B).

* **Principal:** Graft Linux-personality socket layer translating POSIX/Linux stream socket calls (`socket`, `connect`, `send`, `recv`, `shutdown`, `poll`) onto FrankenOS native socket/TCP objects (`NET.01` / `NET.03`) for BusyBox TCP echo and HTTP/1.1 fetch clients.
* **Supported increment:** Clean-room POSIX/System V network byte-order address encoding, full-duplex connected stream sockets with `shutdown(SHUT_WR)` and `shutdown(SHUT_RD)` half-close preserving unread receive bytes before EOF, accurate `POLLIN` / `POLLOUT` / `POLLRDHUP` / `POLLHUP` readiness transitions, `EPIPE` on writes after `SHUT_WR`, and byte-exact BusyBox TCP echo and HTTP/1.1 response reassembly across arbitrarily fragmented peer segments.
* **Exclusions:** G2 local `AF_UNIX` `SCM_RIGHTS` descriptor passing and rights-cycle collection (`fos-qpauz`), `getifaddrs`, and `curl` through the egress broker (`GFT.07 G2`).

## Objects and transitions

* **`GraftSockAddrIn` (POSIX network byte order):** Encodes IPv4 `[u8; 4]` and TCP port `u16` in big-endian wire bytes (`to_be_bytes` / `from_be_bytes`) with exact round-trip parity.
* **`GraftStreamSocket`:**
  * States: `Created -> Connected -> HalfClosedWr | HalfClosedRd -> Closed`.
  * Separate `rx_buf` (incoming peer bytes), `tx_buf` (outgoing bytes to peer), `local_wr_closed` (`SHUT_WR`), `local_rd_closed` (`SHUT_RD`), `peer_fin_received`.
  * `shutdown(SHUT_WR)`: marks `local_wr_closed = true`, sends FIN to peer, rejects subsequent local `send` with `EPIPE`, while preserving unread bytes in `rx_buf` for full `recv` drain before returning `0` (EOF)!
  * `poll_readiness()`: computes POSIX/Linux readiness bits (`POLLIN` while `rx_buf` non-empty OR `peer_fin_received`; `POLLRDHUP` when `peer_fin_received`; `POLLOUT` when `!local_wr_closed`; `POLLHUP` when both directions closed).
* **`BusyBoxEchoClient` & `BusyBoxHttpClient`:**
  * Drive `GraftStreamSocket` over fragmented peer TCP segments (1-byte, 3-byte, split header/body chunks): echo verifies byte-for-byte echo parity and clean half-close EOF; HTTP/1.1 client parses status line (`200 OK`), `Content-Length`, and body across arbitrary splits and returns exit status `0` only on complete valid response!

## Invariants

* **`FOS-INV-02` / `FOS-INV-24` (G1):** Graft socket descriptors confer only the zone's admitted network capability; clean-room ABI facts derive strictly from published POSIX/RFC specifications and black-box probes (`§32.7`). Enforced by `GraftSocketTable` and checked by `verify_invariants`.

## Failures

* **Write after `SHUT_WR` (`EPIPE`):** Fails closed without mutating peer stream.
* **Read/write on unconnected or invalid descriptor (`ENOTCONN` / `EBADF`):** Returns exact POSIX error code.
* **Truncated or malformed HTTP peer response (`HttpTruncated` / `HttpMalformed`):** BusyBox HTTP client returns non-zero exit status rather than silently accepting partial output.

## Nerve interface

* **Caller:** Unmodified Linux binaries (BusyBox `nc` / `wget`) inside a Linux zone invoking Graft socket traps under `Cx`.
* **Rights:** Zone network capability scoped by `NET.03` allowlist and `NET.01` TCP state machine.
* **Effects:** R0 (`poll`, `recv`), R1 (`socket`, `connect`, `send`, `shutdown`, `close` inside zone network scope).
* **Evidence:** Structured per-case records logging big-endian port/IPv4 parity, unread bytes drained after half-close, `poll` bitmasks across transitions, fragment count reassembled, HTTP status code, and client exit code.

## Lab scenarios

Executed via `fos-nucleus-region gft07` and orchestrated by `scripts/test_gft07_e2e.py` (`Simulated` embedding):

* **`fos-75pq`:** Half-close a connected socket (`SHUT_WR`) while unread bytes remain queued; verify network byte order, `EPIPE` on post-`SHUT_WR` send, complete drain of unread bytes followed by EOF (`0`), and exact `POLLIN`/`POLLRDHUP`/`POLLHUP` transitions.
* **`fos-p3cu`:** Fragment a test peer's TCP echo payload and HTTP/1.1 response across tiny multi-segment chunks; verify byte-exact BusyBox TCP echo and HTTP fetch output and exit status `0` (plus negative control rejecting truncated HTTP body).
* **`fos-kfre`:** Integrated E2E reconciliation joining both unit rows and clean-fixture replay.

## Open questions

* **Owner (`GFT.07 G2`):** `AF_UNIX` `SCM_RIGHTS` descriptor passing, cycle collection, `getifaddrs`, and egress-broker `curl` belong to G2 (`fos-qpauz`); G1 delivers connected TCP stream sockets, half-close readiness, and fragmented BusyBox TCP echo and HTTP fetch.
