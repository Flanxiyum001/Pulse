# Developer SDK and integration platform (v0.8 preview)

The supported integration path uses the Ed25519 participant endpoints, not the legacy HMAC server. Both SDKs sign the same version-1 canonical envelope and use session-scoped credentials. They do not establish identity, human presence or clean gameplay. Treat rejected or missing evidence as review context, never an automated penalty.

## Prerequisites

An authorized operator enrolls a participant-controlled Ed25519 public key, creates a unique session and issues a short-lived scoped credential using the existing provisioning tool. See [pilot setup](independent-pilot.md) and [TLS staging](deployment-staging.md). The operator must establish session ownership and informed consent independently. Keep administrator and service credentials out of participant applications. Private signing keys belong on the participant's trusted machine. Use encrypted storage or an appropriate OS key store. Software keys are exportable; hardware-backed custody is pending.

## Python 3.10+

Install from a checkout: `python -m pip install '.[verification]'`. This is a private developer preview, not a PyPI release.

```python
from pulse.client import Client, SDKError
from pulse.pilot_client import read_key

# Supply these values through a secure local prompt or key store.
key = read_key(key_path, passphrase)
client = Client("https://127.0.0.1:8443", session_id, key, scoped_token,
                ca_file="deploy/tls/cert.pem")  # staging CA only
# scorer is the locally loaded HybridScorer; window is a consented aggregate.
try:
    verdict = client.submit_window(window, scorer, consent=participant_consented)
except SDKError:
    verdict = None  # unavailable evidence, not suspicious behavior
```

For custom models, `submit_claim(claim, consent=True)` accepts only the defined label, integer score in basis points (or null for uncertain), and policy digest. An approved policy is required by the hardened gateway. No raw window, identities or private key are transmitted. HTTPS validates certificates and hostnames; supply a CA only for a trusted private staging environment. For explicit local development only, allow_loopback_http=True permits literal 127.0.0.1 HTTP. No redirects or retries; failures require a new challenge. Python socket timeout is an idle/operation timeout, not a total deadline.

The existing pilot CLI now uses this SDK and accepts `--origin https://127.0.0.1:8443 --ca-file deploy/tls/cert.pem` with the existing run flags. Its default is local HTTP. Use an approved model with the hardened gateway (no-model claims are rejected).

## TypeScript / Node.js 22+

From sdk/typescript run `npm install --ignore-scripts`, then `npm run build`. The package is private and is not published. Runtime uses Node built-ins, not browser APIs.

```typescript
import { createPrivateKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { Client } from "./dist/index.js";

const key = createPrivateKey({key: encryptedPem, passphrase});
const client = new Client({
  origin: "https://127.0.0.1:8443", sessionId, key, credential: scopedToken,
  ca: readFileSync("deploy/tls/cert.pem"), // staging only
});
const verdict = await client.submitClaim(claim, participantConsented);
```

Node does not implement Windows input capture or model training. It accepts only a claim computed locally by your trusted application. Do not generate scores from arbitrary user-supplied data or expose a key/token in a browser bundle. Both SDKs require explicit consent per submission; neither starts capture automatically. Integrators must stop capture and sending when consent is withdrawn.

## Protocol and error handling

POST /v1/pilot/challenges receives session_id and key_id. Verify version and key/session binding before signing. POST /v1/pilot/verify sends those context fields plus the signed envelope. The returned object is exactly valid (boolean) and reason (machine-readable string). HTTP 200 does not imply acceptance. A valid result authenticates a signed claim, not its truth. Unknown policies, expired/used challenges and invalid signatures return valid:false. HTTP failures, malformed responses and transport failures raise SDKError. Never blindly retry a signed envelope. A fresh request can produce a fresh challenge; do not attempt retries without new consent context.

Both clients restrict origins, use fixed participant routes, reject redirects, bound responses and validate challenge/verdict shapes. Python also rejects duplicate JSON keys; Node uses the built-in JSON parser with schema checks, so duplicate response keys are not separately detected. TLS trust and endpoint configuration are part of the security boundary.

## Tests and launch gates

The fixture tests/fixtures/attestation-v1.json contains a publicly known deterministic test seed and signature; never use the seed outside tests. Python and TypeScript must generate the identical signature. The Node integration test uses the actual Python verification API with disposable state. SDK CI supplies a temporary certificate and checks that untrusted TLS fails and explicitly trusted TLS succeeds. No actual cloud deployment, third-party integration or Windows hardware validation is implied. Public registry publishing remains disabled. See [launch checklist](launch-checklist.md).
