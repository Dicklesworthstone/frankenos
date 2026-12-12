# registry-check

The [GOV.02 checker](../../../docs/spec/registries.md) is a safe, std-only
development library. The caller supplies reviewed requirements, observed
rows and the memory and CPU for a finite check. It has no service principal,
capabilities, external effects, callbacks, persistent state or unsafe sites.
It returns the first discrepancy in a deterministic order without echoing
untrusted data. Discard interrupted attempts and restart with the same
snapshot. The scaffold policy forbids unsafe code on every target.

The caller must obtain checker identities, target inventory, due subjects
and permitted edges independently of the observations. This layer checks
those relationships. It cannot establish source provenance, exercise a
checker or grant proof credit.
