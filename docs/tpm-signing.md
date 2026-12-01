# Windows TPM-backed signing preview

This is an optional signing implementation, not remote device attestation or a verified hardware-trust signal. Windows must provide Microsoft Platform Crypto Provider with ECDSA P-256 support. The code uses CNG NCrypt APIs, requires the provider's hardware implementation flag, creates a named current-user key with signing-only usage and zero private export policy, and verifies those properties on every reopen. It exports only the public point, hashes the existing protocol-v2 message using SHA-256 and requests a fixed-width ECDSA signature. It does not automatically fall back to software. Provider property support varies; any failure stops the hardware path. Real TPM compatibility has not yet been demonstrated.

References: [Microsoft CNG providers](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers), [key properties](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers), [CNG signing](https://learn.microsoft.com/en-us/windows/win32/seccng/signing-data-with-cng).

## Protocol compatibility

Existing Ed25519 enrollment and identifiers remain unchanged. New administrator-only POST /v1/keys/p256 accepts a 65-byte uncompressed SEC1 P-256 public point (130 lowercase hex characters). It validates the curve point, stores the raw public bytes in the existing keys table, and derives the key identifier as SHA-256 of ASCII Pulse/key/p256/v1, a zero byte, and the public point. Existing 32-byte Ed25519 records are distinguished by length; P-256 uses a 65-byte point with prefix 04. No schema migration is needed. The algorithm is selected by the trusted enrolled key, never by an envelope field. The challenge and evidence canonical bytes remain v2. P-256 signature bytes are fixed-width big-endian r||s, 32 bytes each, encoded as 128 lowercase hex characters; verification uses ECDSA with SHA-256. Nonce consumption, session authorization and server scoring remain unchanged.

**A P-256 key is not evidence of a TPM.** The server also accepts mathematically valid software-generated P-256 keys via authorized enrollment; it has no way to distinguish them. No TPM provenance flag, hardware badge, remote key-attestation validation, measured boot or trusted input capture is implemented.

## Local pilot (Windows only)

Run from a reviewed checkout with the attestation extra installed. Check TPM availability using Windows Security or Get-Tpm. Use a normal user account; do not clear the TPM, alter firmware or change organization-managed policies.

```powershell
pulse-pilot keygen --tpm-name Pulse-local01
```

The command prints the public point and key ID. It refuses existing names, does not save a PEM private key and does not use software fallback. Names must begin Pulse-. An administrator enrolls the point, authorizes a new session and mints a scoped token using the local v2 API:

```python
kid = admin.enroll_p256(public_key_hex)
admin.authorize_session("tpm-local01", kid)
credential = admin.mint_participant("tpm-local01", kid)["token"]
```

Run the participant CLI, which still prompts for consent and token before input capture:

```powershell
pulse-pilot run --tpm-name Pulse-local01 --session tpm-local01 --windows 12
```

Use the same Windows account that created the key. The private signing operation stays behind the provider; a compromised process under that account may still request signatures. TPM reset, OS/account recovery, device replacement or provider policy changes can make keys unusable. Do not share or back up a private key. For rotation generate a different name/key, enroll it and authorize a new session; revoke the old server key before deleting its local object. Revocation is separate from deletion. To delete a named key intentionally, use the exact printed key ID:

```powershell
pulse-pilot delete-tpm --tpm-name Pulse-local01 --key-id KEY_ID
```

Deletion is permanent and requires typed confirmation; no automatic key deletion or fallback on failure.

## Tests and remaining gates

Portable tests use a software test double for the provider, actual cryptographic P-256 verification, API role separation and replay checks; they are not TPM tests. For a consenting tester on a suitable physical Windows PC, enable the separate test:

```powershell
$env:PULSE_TEST_PHYSICAL_TPM = "1"
python -m unittest discover -s tests -p test_tpm.py -v
Remove-Item Env:PULSE_TEST_PHYSICAL_TPM
```

It creates a uniquely named temporary key, reopens it, signs synthetic evidence, verifies and deletes it. The hardware test is skipped by default. Check for orphaned test keys if provider creation/deletion fails. No physical result is supplied. Independent review must validate provider policy semantics, actual non-exportability, hardware and OS compatibility, key lifecycle and failure behavior. Remote device trust would require authenticated TPM key attestation, proof of key creation and policy, trusted endorsement/attestation roots, freshness and revocation; even that does not establish real human presence or genuine input. Public deployment remains blocked.
