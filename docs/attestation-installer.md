# Remote key attestation and Windows distribution preview

## Remote key provenance

The new relying-party adapter consumes short-lived assertions from a **separate, trusted attestation authority**. It is not a TPM quote validator or issuer. No real attestation service is configured. Microsoft AD CS's documented TPM key attestation path is RSA-only, whereas Pulse's current TPM keys are P-256; do not substitute an AD CS certificate or trust an unverified client claim. See [Microsoft TPM key attestation](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation).

Configure a unique deployment audience and a pinned Ed25519 *authority* public key using --authority-public-key and --authority-audience on pulse-server. Use a dedicated database and run only that verification service against it. With this mode enabled, both service and participant verification require an authority assertion for every P-256 challenge. Existing ordinary endpoints fail closed; Ed25519 device keys are rejected in this mode. Without configuration, existing verification remains unchanged and attested requests are rejected. Never share the database with a permissive service. There is no persistent trust flag in the roster.

The trusted external authority must independently verify TPM key creation and possession, endorsement roots, key policy, freshness and revocation for the precise enrolled P-256 point. It must refuse software keys and unsupported configurations; this is a separate engineering and independent review gate, not provided by Pulse. It signs exactly the claims object using Ed25519 over the ASCII prefix Pulse/authority-result/v1 followed by a zero byte and compact lexicographically sorted ASCII JSON.

Claims: version=1, audience (deployment code), challenge_sha256 (SHA-256 hex of the existing v2 canonical challenge JSON), key_id (enrolled key identifier), issued_at and expires_at (integer UTC seconds, within the original challenge), result="tpm_key_verified". Envelope: {"claims": claims, "signature": lowercase 128-character hex}. The authority key must never be available to participants or the verifier. Only send the minimum challenge/key material necessary to the approved authority; no raw input, EK or serial numbers should be collected by Pulse itself. The trusted service submits the signed evidence and assertion at /v1/attested-verify; participants use /v1/participant/attested-verify with their scoped token. Python ParticipantClient.submit accepts authority_callback(challenge), supplied by a trusted integrator. No callback is bundled; the pilot CLI does not support this mode yet.

The authority signature, audience, exact challenge digest, key binding and expiry are checked before evidence acceptance and expiry is rechecked after scoring. Device signature and one-time nonce consumption remain mandatory. Short assertion validity limits replay; rotate the pinned authority key by restarting the service, invalidating outstanding challenges and tokens as appropriate. No online authority revocation, boot measurements, trust-list lifecycle, raw TPM validation or genuine input guarantee is implemented. Tests use a synthetic issuer and software P-256 fixture; never use such a fixture as a real authority.

## Windows installer

Build on a clean x64 Windows machine with Python 3.12, reviewed Inno Setup 6 (ISCC), and Windows SDK SignTool. Review dependencies and tool integrity before release. From repository root:

    python -m pip install ".[attestation]" pyinstaller==6.22.3
    ./release/windows/build.ps1

The build bundles desktop diagnostics and the console pilot, installs per-user without elevation, adds a Start menu shortcut, and does not auto-start, collect input or configure a server. No Python installation is required on the target machine. The unsigned CI artifact is labeled UNSIGNED and is for internal testing only. CI installs it, runs pilot --help, checks no Pulse process remains and uninstalls it; no capture or TPM hardware test is performed. The script also writes a SHA-256 manifest. Do not distribute an unsigned build as trusted software.

To produce a signed build, an authorized maintainer on a controlled signing machine must already possess a valid code-signing certificate backed by approved key custody in CurrentUser\My. Use a trusted RFC 3161 HTTPS timestamp service and the Windows SDK SignTool executable. Do not upload the private key, PFX, password or certificate PIN to GitHub. The optional signing path selects the explicit certificate thumbprint, signs the two Pulse launchers, configures Inno to sign setup and uninstaller, and checks the final signature, signer and timestamp. Third-party bundled DLLs retain their original signatures or lack thereof; review them separately. Example (replace placeholders):

    ./release/windows/build.ps1 -Sign -CertificateThumbprint THUMBPRINT -TimestampUrl https://YOUR-TIMESTAMP-SERVICE -SignTool "C:\Path\To\signtool.exe"

Run SignTool verify /pa /all /tw on both launchers, setup and installed uninstaller on a clean test PC. Verify expected publisher, certificate chain/revocation, trusted timestamp, installer SHA-256, install/launch/consent/stop/uninstall behavior. Do not bypass SmartScreen or install untrusted roots. No signing certificate was supplied or purchased. No signed artifact, external release or signature certification is claimed. Public distribution remains blocked pending licensing, signed-artifact verification, hardware testing, independent security review and beta evidence. See [Microsoft SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool).

For the current required signing parameters and separate candidate output, use [Authenticode signing](authenticode-signing.md) instead of the earlier command example.

A narrower independently pinned AK TPM2_Certify issuer is now available in [TPM authority integration](tpm-authority.md). It does not implement initial EK/AK trust bootstrap or Windows evidence collection.
