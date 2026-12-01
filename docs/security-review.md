# Internal security review — protocol v2 private candidate

Scope: static review of the hardware-validation branch (commit 1cf54d257289c711221b5cee1daa49b30cbd6592) and targeted regression tests. This is **not an independent third-party audit**, penetration test, certification or production approval. No live infrastructure, real participant data or physical Windows hardware was examined. Severity is qualitative and provisional; no CVSS score or exploitability measurement is asserted.

## Findings and disposition

| ID | Severity | Finding | Disposition |
| --- | --- | --- | --- |
| P-01 | High (privacy) | Nested evidence allowed arbitrary short ASCII strings, lists and unknown fields, conflicting with data minimization. | Restrict to known aggregate fields, numeric bounds and fixed regularity vocabulary; regression tests. Numeric steganography/fabrication remain possible; server validation cannot prevent an untrusted client sending arbitrary HTTP bytes. |
| P-02 | High (privacy) | Stop cleared the thread reference even after join timed out; late callbacks could retain input. | Clear and disable buffering atomically before shutdown; retain a live thread reference and warn on timeout. Hardware termination and GUI warning behavior need physical validation. |
| P-03 | Medium | Invalid/nonfinite scorer output could fail during conversion to basis points. | Validate type/range and return invalid_window with no score; validate configured threshold. |
| P-04 | Medium | Challenge could expire during scoring; accepted timestamp preceded scoring. | Recheck expiry and scoped credential after scoring before recording receipt. |
| P-05 | High (inherent) | Software-controlled capture and exportable keys can sign invented aggregate evidence. | Open: trusted capture design, key custody, adversarial assessment. TPM alone cannot prove genuine input. Never describe signed evidence as proof of humanity. |
| P-06 | High (deployment) | Reference API is loopback HTTP, shared administrator/service secrets, no production tenant isolation or comprehensive rate limits. | Open: hardened v2 gateway, authenticated identity/session authorization, per-account limits, abuse testing and secrets rotation. Do not expose publicly. |
| P-07 | Medium | Python-specific floating-point canonicalization lacks portable v2 wire specification. | Open: specify canonical representation, cross-language vectors, independent protocol review. |
| P-08 | Medium | SQLite wall-clock expiry and backup restore can affect freshness; retained metadata and backups need lifecycle controls. | Open: clock/restore policy, scoped-token rotation, replay-safe restore, deletion and incident exercises. |
| P-09 | Medium | Raw event buffers can grow while capture is active; OS event delivery and injected-input detection are not validated. | Open: bound buffers, report lost/overflow windows, test resource pressure and actual Windows behavior. |
| P-10 | High (product) | No held-out human evidence or independent review of false positives/accessibility. | Open: independent beta; no automatic enforcement or launch. |

## Independent assessor brief

Engage an external security reviewer who did not author the implementation. Agree scope and authorization in writing; use an isolated test environment and synthetic credentials/data. Provide a pinned commit, dependency list, protocol and data-flow diagrams, threat model, consent/deletion design, CI results and this finding log. Ask for tests of schema/canonicalization, key custody, replay/expiry/concurrency, enrollment and session isolation, credential rotation, transport and abuse controls, Windows capture shutdown, local storage and data egress, dependency/build provenance, and recovery. Require written findings, severity rationale, reproduction in authorized test infrastructure, remediation and independent retest. Track unresolved issues and acceptance explicitly. Do not send private participant recordings or live credentials.

## Release gate

No independent auditor has been engaged. No certification or audit pass is claimed. Automated regression tests cannot clear the external review gate. Public deployment remains blocked on P-05 through P-10, actual Windows shutdown testing, independent review and retest, and the launch checklist.

## Subsequent TPM signing preview

P-05 remains open: an optional Windows P-256 provider path reduces private-key export exposure if verified on hardware, but does not establish remote key provenance or trusted input. See [TPM signing preview](tpm-signing.md). No independent audit or physical test has been completed.
