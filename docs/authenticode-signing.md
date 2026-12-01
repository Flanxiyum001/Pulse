# Authenticode release signing — private candidate

No certificate, signed installer or signing service is currently configured. Do not use a self-signed certificate as a substitute for trusted public signing. This pipeline does not grant SmartScreen reputation or authorize release.

An authorized maintainer must obtain a code-signing certificate from an appropriate publicly trusted CA or approved signing provider, with hardware-protected or provider-managed key custody. The local SignTool path expects an accessible certificate in CurrentUser\My. Cloud signing integrations may need separate work. Choose the actual legal publisher identity; do not invent an affiliation. No PFX, private keys, passwords, tokens or PINs belong in Git or CI. Review current eligibility and costs before purchase.

On the controlled signing machine, list candidate certificates:

    Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object Subject,Thumbprint,NotAfter,HasPrivateKey

Independently confirm the subject and SHA-256 certificate fingerprint with the issuer or authorized release owner. Use Get-CertificateSha256 in release/windows/authenticode.ps1 to compute the fingerprint of an approved certificate. The SHA-1 thumbprint only selects a Windows certificate; signatures use SHA-256. Never derive approval from the untrusted candidate itself.

Build on a reviewed immutable checkout with vetted dependencies and Windows SDK SignTool:

    ./release/windows/build.ps1 -Sign -CertificateThumbprint THUMBPRINT -ExpectedPublisher 'CN=APPROVED_SUBJECT' -ExpectedCertificateSha256 CERT_SHA256 -TimestampUrl https://APPROVED_TIMESTAMP_SERVICE -SignTool 'C:\Path\To\signtool.exe'

The script checks certificate validity, key availability, code-signing EKU and approved identity; signs both launchers, setup and uninstaller using SHA-256 and RFC 3161 timestamping. The launchers and setup must pass Windows Authenticode policy, signer and timestamp checks. Signed candidate output remains in dist/installer-candidate, distinct from unsigned CI output. A failed build can leave incomplete files; do not distribute them. SIGNING-CANDIDATE.json and SHA256SUMS.txt are candidate records, not authenticated provenance.

On a separate fresh disposable Windows VM with normal trust settings and online revocation checking, independently confirm the exact reviewed installer SHA-256 and approved publisher pin. Run:

    ./release/windows/verify-signed.ps1 -Installer PATH_TO_SETUP -Manifest PATH_TO_MANIFEST -ExpectedInstallerSha256 APPROVED_INSTALLER_SHA256 -ExpectedPublisher 'CN=APPROVED_SUBJECT' -ExpectedCertificateSha256 CERT_SHA256 -SignTool 'C:\Path\To\signtool.exe' -DisposableVm

The verifier rejects unsigned, invalid, mismatched or untimestamped setup before executing it. It installs into a unique temporary directory, checks both launchers and the installed uninstaller, verifies launcher hashes, invokes pilot --help and verifies uninstall. If checks fail, discard the VM rather than execute an untrusted uninstaller. The manifest itself is unsigned and cannot replace separately approved hash and publisher values. This does not validate actual input capture, TPM or every bundled third-party binary. Trust checks rely on local policy and network conditions; review certificate revocation and supply chain independently.

PR CI has no signing secrets and tests incorrect publisher pins, bad hashes, tampered unsigned artifacts and unsigned signature rejection, followed by existing unsigned install/uninstall smoke. Real positive signing and signed installation require the actual certificate and a controlled signing machine, neither supplied here. No publishing or trust store modifications. Repeat acceptance on certificate rotation.
