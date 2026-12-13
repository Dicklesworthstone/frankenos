# Hosted system seam

The embedding supplies open files, connected streams, child processes and dedicated one-use IPC sockets. It pays for those resources, supplies a clock domain and owns cancellation. The [six vectors](../../../docs/spec/seam.md) cover the operations on already granted resources. Caller code cannot supply a name to open or a command to execute through these interfaces. Only the embedding opens the OS entropy source.

Use seekable regular files without append mode. Preserve partial counts. Time out host socket waits. Discard an IPC endpoint after dispatch, including on uncertain outcomes. Reconcile any unknown effect with the server before considering another request. The host owns recovery of its files and child processes. Hosted results establish no native isolation, durability or interrupt latency.

Reject an already cancelled submission before starting a scoped worker. Report worker creation failure as `Unavailable`. Recheck cancellation on the worker before entering the callback, which may have effects before its first primitive call. After dispatch preserve the callback's result, including an uncertain outcome.

Only supply exclusive sockets and a peer that replies once, after receiving the
request. A datagram already in the receive queue at the dispatch check consumes
the endpoint and returns `Denied` without sending. A failed queue check returns
`Unavailable`. The check cannot authenticate a reply racing a live request.
