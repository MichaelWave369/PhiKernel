# Permanent R0.2 execution checkpoint

Nine actual VM runs executed clean published source `632b0b65c740daff8d76f9654c53d069bfc5f9ee`.
The ledger retains exact build/image/source/compiler/emulator/firmware identities,
commands, fresh challenges, raw-log hashes and factored build manifests. Raw serial,
stdout/stderr and captured disk-sector snapshots are preserved byte for byte.
Parsed events are redundant with raw serial and can be reconstructed by the strict
verifier; they are not duplicated in this normalized ledger. The corruption VM's
exit 35 is the required rejection, not a successful boot.

The separate prepared-baseline directory retains five clean R0.1 regression runs
at local commit `eb124350c5cd3f72dfbe70f5ee778166698cb39c`. Its full tree exactly matches
the published source tree, but commit/image identities are distinct and remain
explicit. These runs are not mislabeled as executions of the published commit.

This snapshot is permanent evidence for its named sources, not certification of a
new documentation/evidence follow-up. The current PR head must pass its own CI.
Hardware and release remain unqualified; no authority is granted by these files.
