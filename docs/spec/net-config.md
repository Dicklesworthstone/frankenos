# Address configuration, routing, DNS resolver and time synchronization (`NET.05`)

## Scope

* **Work item:** `NET.05` (`fos-v9uxq`: `fos-halm`, `fos-rl4w`, `fos-m469`, `fos-8svc`, `fos-6ksg`)
* **Decision:** `DEC-76` (Zone networking separates synthetic brokered DNS bindings from external upstream resolution, isolates exact-name reservations from wildcard exhaustion, fences pooled connections by binding generation on revocation even within TTL, requires §13.7 mediation on shared IPs, and keeps monotonic time immune to backward wall-clock slews)
* **First gate:** `G2`
* **Plan references:** [§13.6 Configuration, names and time](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#136-configuration-names-and-time), [§13.7 Network capabilities and the egress broker's data path](../../COMPREHENSIVE_PLAN_FOR_FRANKENOS.md#137-network-capabilities-and-the-egress-brokers-data-path)
* **Principal:** `fos-nucleus-region` network configuration, DNS, and time engine (`crates/nucleus/fos-nucleus-region/src/net_config.rs`, `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).
* **Supported increment:**
  1. Interface/route configuration & trusted monotonic time (`fos-halm`): supports live interface/route installation while slewing wall time backward, proving monotonic timers stay strictly ordered and rejecting unauthenticated attempts to widen time trust (`UnauthenticatedTimeTrustWidening`).
  2. Synthetic vs upstream DNS separation (`fos-rl4w`): broker-only zones resolving admitted wildcards receive scoped synthetic addresses with zero external upstream queries (`upstream_queries == 0`); forbidden names and rebinding answers pointing to link-local metadata (`169.254.169.254`, `169.254.170.2`) or loopback (`127.0.0.1`) fail closed (`ForbiddenName`, `RebindToMetadataForbidden`).
  3. Zone-local bindings & 10,000-wildcard exhaustion policy (`fos-m469`): partitions exact-name reservations from the bounded wildcard synthetic pool; driving 10,000 wildcard lookups preserves every exact-name reservation intact and never recycles a live or uncooled synthetic address to a different name.
  4. TTL revocation & §13.7 shared-IP mediation (`fos-8svc`): revoking a binding while still within its cached TTL immediately invalidates pooled connections holding the retired generation (`BindingGenerationRevoked`); name-only grants over shared backend IPs enforce §13.7 Host/SNI mediation (`NameMediationRequiredForSharedIp`).
* **Exclusions:** External NTP/NTS UDP wire sockets and DHCP client packet parsing (provided by `netd` service wrappers over `NET.01`/`NET.02`).

## Objects and transitions

* **`TimeAuthority`:** Maintains strictly monotonic `monotonic_ns`, adjustable `wall_ns`, `TimeTrustLevel`, and ordered `MonotonicTimer` deadlines.
* **`RouteTable`:** Deterministic longest-prefix-match IPv4 route table with interface binding and live route updates.
* **`ZoneDnsResolver`:** Per-zone policy (`BrokerOnlySynthetic | DirectUpstreamAllowed`), isolated exact-name reservation table, bounded wildcard synthetic pool with cooldown and generation counters, revocation table, and upstream observer counter.
* **`PooledConnectionHandle`:** Carries `(zone_id, bound_name, synthetic_ip, binding_generation)` rechecked on every send against authoritative revocation state.

## Invariants

* **No plan invariant (§13.6):** Monotonic timers never move backward or invert order across backward wall-clock slews, and unauthenticated callers cannot widen time trust (`fos-halm`).
* **FOS-INV-49:** Broker-only zones never disclose DNS queries to external upstream resolvers, never rebind to metadata/loopback targets, and never reuse revoked or cross-name recycled synthetic bindings (`fos-rl4w`, `fos-m469`, `fos-8svc`).

## Failures

* **Unauthenticated time-trust widening (`fos-halm`):** Fails closed (`UnauthenticatedTimeTrustWidening`).
* **Forbidden name or metadata/loopback DNS rebinding (`fos-rl4w`):** Fails closed (`ForbiddenName` / `RebindToMetadataForbidden`).
* **Wildcard pool exhaustion (`fos-m469`):** Fails closed (`WildcardPoolExhausted`) while leaving exact-name reservations untouched and never recycling active addresses to another name.
* **Pooled connection reuse after in-TTL revocation (`fos-8svc`):** Fails closed (`BindingGenerationRevoked`).
* **Unmediated or wrong-SNI access over shared backend IP (`fos-8svc`):** Fails closed (`NameMediationRequiredForSharedIp`).

## Nerve interface

* **Callers:** `netd` control plane, `fos net`, and `crates/nucleus/fos-nucleus-region/tests/net05.rs`.
* **Operations:** `net.route_upsert`, `net.time_slew`, `net.dns_resolve`, `net.dns_revoke`, `net.pool_authorize`.

## Lab scenarios

1. `fos_halm_backward_wall_slew_preserves_monotonic_order_and_blocks_trust_widening`: Slews wall clock backward during route changes, confirms monotonic timer ordering holds, and rejects unauthenticated widening of time trust.
2. `fos_rl4w_broker_only_synthetic_dns_zero_upstream_and_metadata_rebind_refused`: Resolves admitted wildcards in a broker-only zone with 0 external upstream queries and rejects forbidden names and metadata/loopback rebinding answers.
3. `fos_m469_ten_thousand_wildcards_preserve_exact_reservations_and_block_stale_recycle`: Drives 10,000 wildcard lookups through a constrained zone verifying exact-name reservations remain intact and no live/stale synthetic IP is recycled for another name.
4. `fos_8svc_in_ttl_revocation_fences_pooled_conn_and_shared_ip_requires_mediation`: Revokes a binding while still within cached TTL, denies reuse on an existing pooled connection, and requires §13.7 SNI/Host mediation on shared backend IPs.

## Open questions

* **Default synthetic IPv6 ULA prefix per zone (owner: networking lead):** Safe default: `100.64.0.0/16` per-zone synthetic IPv4 CGNAT space with partitioned exact-name (`100.64.0.0/24`) and wildcard (`100.64.1.0/24`) pools.
