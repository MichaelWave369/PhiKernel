# Portable continuity investigation at R0.3

This is a read-only contract review, not a port or native runtime qualification.
Reviewed source was pinned before proposing an integration boundary.

| Project and inspected head | Actual reviewed interface | Native integration disposition |
| --- | --- | --- |
| PhiMemory9 `d897308cb0af166bda9c897eac6ed03d8958577d` | `scripts/living_native_continuity.mjs`: a disposable PocketMesh external-anchor experiment with signed nonce/counter/digest checks, synthetic HELD output, authority NONE | Keep witness/consent/revocation semantics explicit. A reference experiment is not a production/native authority service. No Node runtime imported. |
| Memoria `31a4d9a24ecf72ca6b1a5341f8710827b1555cba` | `db/genomememory_export.py`: explicit fixture/application marker, native can_read check, seven metadata columns, maximum 256 rows, synthetic r0.4 export | Start with reviewed metadata only. Its embedded older SOURCE_REVISION identifies the export schema base; it is not the current repository head. No automatic API, cipher or vector-store port. |
| PhiGenesis `a58b4d25509d96c1c7a502cb82009def1f42a55a` | `runtime/cycle3/native_memory.py`: digest-approved offline SQLite snapshot, WAL refusal, exact request fields, statement/record caps and declared expiry/source overlays | Preserve digest approval and source/consent distinctions in a future user-space adapter. Its 8-MiB source bound exceeds the current native 32-KiB file bound. No implicit database/runtime compatibility. |
| PhiKernel `72850ca7f5b2455a97bd615cb3a5035838e27dfc` | `anchor.py`, `capsule.py`: canonical signed manifests, Argon2id/AES-GCM envelopes, lineage and guarded memory writes | Preserve opaque sealed bytes and canonical signatures. Existing 64-MiB Argon2 memory parameters exceed the native frame pool. The Python implementation and constitutional tests remain on the host track. |

A future portable record needs a version, explicit namespace/subject, source
revision and digest, payload byte count/hash, lineage, consent/revocation epoch
and bounded validity declarations. Record content remains data. It must not
contain live device handles, kernel addresses, executable grants or restored
credentials. Import requires a current separately authenticated principal and
fresh, bounded file/service authority. Expiry and deletion must propagate to
indexes, snapshots and cached derivations without treating a restored checkpoint
as permission to re-express forgotten content.

The current filesystem can transport opaque bounded byte records through
ordinary user-space handles. It does not implement these projects' SQL schemas,
vector indexes, inference, sealed-capsule cryptography or consent protocols.
Chunking, encryption/KDF budgeting, key custody, retained deletion proofs and
cross-process quotas require their own executable acceptance cases before an
adapter may be called native. The public development image key is never an
identity/capsule signing root. No dependency is ported on the strength of this
review, and no private implementation is copied into PhiOS.
