# TPM2_Certify authority integration (private research preview)

Pulse now contains a narrow proof verifier and issuer for independently enrolled P-256 attestation keys (AKs). Unlike the previous relying-party-only adapter, the issuer checks actual binary TPM certification structures and a trusted AK signature before issuing the existing Pulse authority assertion. It does **not** authenticate an unknown AK or enroll a device remotely from scratch. No physical TPM, Windows proof collector, commercial trust service or live deployment is validated.

## Trust bootstrap (required, not implemented)

A separate qualified enrollment assessor must validate the TPM endorsement key (EK) certificate chain, manufacturer trust roots, revocation and proof of possession; establish that the exact AK is a restricted TPM signing key bound to that TPM (e.g. credential activation binding the AK Name to the EK); verify the AK public area, attributes and qualified Name; and bind the intended Pulse public key to that enrolled AK and participant through an authorized process. An arbitrary public key or local provider flag is never sufficient. Reject software/vTPM or unsupported provenance according to the agreed policy. Do not enroll an AK from an untrusted client or use a test key. A maliciously enrolled software AK can manufacture otherwise valid proofs. Independent review of the bootstrap is mandatory.

Create a private, operator-controlled JSON registry, a list of entries with these exact fields: ak_public (130 lowercase hex uncompressed P-256 SEC1 point), ak_qualified_name (68 lowercase hex SHA-256 qualified Name including 000b prefix), device_key_id (64 hex Pulse P-256 ID), expires_at (UTC integer seconds), token_sha256 (SHA-256 hex of a unique high-entropy device-specific authority credential). Do not put registry or private keys in Git. Use a distinct random token from the Pulse participant token; provide only its own token to the device. Do not retain EK identifiers or raw proof histories in Pulse. Registry removal/rotation requires restarting the authority; outstanding results expire within 15 seconds. The verifier cannot infer revocation independently during that interval. Restrict registry and signing key file access and use a separate encrypted Ed25519 authority key, not a participant key.

## Proof contract

The integrator's collector receives 32 bytes from qualifying_data(challenge,audience): SHA-256 of domain Pulse/tpm-certify/v1 plus zero byte and compact sorted JSON containing the audience and exact Pulse challenge. Request TPM2_Certify of the enrolled Pulse signing key with the enrolled AK and this qualifying data. Return a dictionary with public, attest and signature, all lowercase hex: **bare TPMT_PUBLIC**, **bare TPMS_ATTEST**, and **TPMT_SIGNATURE** respectively. If the tool emits a TPM2B wrapper, remove only its exact verified two-byte length prefix from that field, not arbitrary bytes. Check the collector against the actual tool/TPM version. See [TPM2 Certify](https://github.com/tpm2-software/tpm2-tools/blob/master/man/tpm2_certify.1.md) and [credential activation](https://tpm2-tools.readthedocs.io/en/stable/man/tpm2_activatecredential.1/). A Windows CNG collector producing this exact profile is not implemented. Do not claim compatibility with all CNG keys or adapt arbitrary evidence without review.

Supported profile: SHA-256 Name, ECC NIST P-256, unrestricted signing-only key, fixedTPM, fixedParent, sensitiveDataOrigin, permitted auth attributes only, NULL symmetric and KDF, NULL or ECDSA/SHA-256 signing scheme, full 32-byte coordinates, ECDSA/SHA-256 AK signature. Require correct generated magic, certify type, safe clock flag, pinned AK qualified signer, exact qualifying data, computed public Name and enrolled device ID. Reject malformed, truncated, trailing or unsupported data. The signed qualified object Name is checked for supported encoding but its parent chain is not independently reconstructed. TPM clock/reset/firmware fields do not constitute measured boot or firmware approval.

## Private authority service and SDK

From the candidate checkout, run:

    pulse-tpm-authority --trust-registry private/trust.json --signing-key private/authority.pem --audience stage

The service prompts for the encrypted key passphrase and listens only on 127.0.0.1:8091. No production HTTPS gateway, denial-of-service protection, or cloud provisioning is included. Keep on a trusted machine. For a remote test, a reviewed private TLS gateway is a prerequisite; do not expose this HTTP server. Start the existing Pulse verification API in authority-required mode using the authority public key and the same unique audience, separate private database and admin credentials, as documented in attestation-installer.md.

Integration (collector is an independently supplied, reviewed hardware proof function):

    from pulse.authority_service import AuthorityClient
    callback = AuthorityClient(authority_origin, authority_token,
                               authority_public_key, "stage", collector)
    verdict = participant.submit(window, consent=True, authority_callback=callback)

The SDK validates HTTPS certificates/hostnames, fixed route, response size and the returned assertion before passing it to the existing verifier. Explicit allow_loopback_http=True is available only for literal 127.0.0.1. No redirects, retries, automatic collection, fallback to ordinary verification, or trust-store changes. The proof includes no behavioral window; the authority sees the challenge, public key, certification and AK signature. Device signature, session binding and nonce consumption are still enforced by the verification API. Authority is not a replacement for the device signature.

## Validation and limitations

Automated tests construct synthetic TPM structures signed by software keys solely to exercise parser, bindings, trust entry, expiry, credential checks and the local HTTP round trip. No successful real TPM certificate chain, credential activation or live authority issuance has been demonstrated. A real deployment requires independent enrollment and revocation process, hardware proof collector (including Windows compatibility), key lifecycle, actual hardware test vectors, independent protocol/parser audit, TLS and abuse controls. Azure Attestation supports key-certification policies, but no Azure tenant or service is configured and this is not an Azure adapter. No claim of genuine input, identity, measured boot or production device trust is made.
