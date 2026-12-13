# fos-seam

Concrete producer types have private constructors in their respective backends. Issuance requires a borrow of that exact producer. A client can name its own origin, which no admitted consumer accepts as Hosted, Simulated or Native. The backend remains responsible for telling the truth about the observation.

`Submit` schedules work on the primitive service interfaces. `Pending::try_complete` returns either the typed result or the still-owned ticket. Lab code drives a scheduled turn explicitly. The hosted executor borrows a thread scope, so dropping interest cannot orphan a thread. These primitives exercise submission and retirement without claiming native ring performance.

LAB.01 readiness runs this crate in isolation. Each script polls twice before dispatch and
then checks the typed result and effect count. Cancellation while pending takes precedence
over the byte limit. Cancellation after an effect preserves its result, including an unknown
reply. The landing checker independently compares all 18 steps. These contract fixtures
cannot establish that either live backend implements the protocol.

This safe no_std library defines the origin of a service observation (C5, FOS-INV-09). It has no principal, new authority or external dependency. The caller supplies the backend, context, grants and budget. Clock and status observations are reads. Writes, sends and calls require effect checks by the enclosing method before dispatch.

The [seam specification](../../../docs/spec/seam.md) defines the six interfaces. Errors retain their origin. Cancellation never converts an uncertain send to a safe retry. There is no persistent state or restart work. The clock contract checks monotonicity within one domain. Origin typing keeps typed results separate but cannot authenticate a producer or certify its timing, security or implementation.
