# fos-seam

This safe no_std library defines the origin of a service observation (C5, FOS-INV-09). It has no principal, new authority or external dependency. The caller supplies the backend, context, grants and budget. Clock and status observations are reads. Writes, sends and calls require effect checks by the enclosing method before dispatch.

The [seam specification](../../../docs/spec/seam.md) defines the six interfaces. Errors retain their origin. Cancellation never converts an uncertain send to a safe retry. There is no persistent state or restart work. The clock contract checks monotonicity within one domain. Origin typing keeps typed results separate but cannot authenticate a producer or certify its timing, security or implementation.
