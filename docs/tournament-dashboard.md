# Pulse tournament dashboard and Discord summaries (v0.5)

Local organizer research console, not a public anti-cheat service. The console displays the **latest server assessment of each player's signed input evidence**, not proof of human presence, player identity, or clean gameplay. No automatic bans, Discord account surveillance, or role assignment are implemented.

## Local setup

Install the attestation dependency and create an owner-only private directory. Generate distinct random secrets for each service using `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Set them in your local shell environment or secret manager, never in Git.

1. Run the [verification API](verification-api.md) with the administrator and service tokens set:

```bash
python -m pulse.verification_api --db private/verification.db --port 8080
```

2. In a second shell set `PULSE_DASHBOARD_PASSWORD` to a different random secret, then run:

```bash
python -m pulse.dashboard --db private/verification.db --port 8090
```

Open http://127.0.0.1:8090/ and authenticate using username `organizer` and the dashboard password. Both processes must use the same local SQLite file. The browser receives no administrator or service API token. The dashboard uses HTTP Basic authentication, exact loopback Host/Origin checks and a form CSRF token. It is single-organizer, loopback-only HTTP, not safe to expose to other machines. Use only in a trusted local environment; close the browser session after use.

## Tournament workflow

- Use opaque aliases (letters, digits, underscore, hyphen) rather than real names or account identifiers. Create a tournament in the console.
- Use the existing authenticated API to enroll a player-controlled public key and authorize a unique session. Verify the association with the consenting player separately. Registration requires an already-authorized active session.
- Obtain informed consent to store the latest assessment label and its server acceptance time, including disclosure of any planned aggregate Discord publication. Register a player alias with their session ID and record the consent assertion. This assertion is not proof of consent.
- Submit real signed challenges through the verification API. On successful verification only, the same SQLite transaction that consumes the nonce updates the player's latest receipt with the label the *server* computed from the signed window (`human_like`, `needs_review`, or `uncertain` when there was too little input or no model is loaded); the client can't choose it. A receipt contains the acceptance timestamp, label and local sequence; it does not contain the envelope, score, raw features or signatures. Unregistered sessions do not retain receipts and pre-registration evidence is not backfilled.
- Refresh the browser to update the displayed state. **Awaiting** means no receipt; **recent** means accepted less than 60 seconds ago; **stale** means older or clock rollback; **closed** means session closed or key revoked. Recent does not establish continuous activity. The latest label is shown separately from freshness.
- Acknowledge an individual receipt manually; acknowledgement never changes the stored label or freshness and does not clear the player. The sequence check prevents stale review actions; a new accepted receipt requires fresh acknowledgement. Review labels are experimental.
- Withdraw a player using Withdraw / close. This deletes roster evidence and closes the underlying session (including pending challenges). The key and closed session metadata remain under the API retention policy. Do not reuse closed sessions.

## Discord integration: one-shot bot publisher

This is an explicit organizer-triggered publication of aggregate counts, not a persistent Discord bot or slash-command integration. Create an application and bot in the Discord developer portal, invite it only to an organizer-approved channel with View Channel and Send Messages permissions, and keep the bot token in the server-side environment variable `PULSE_DISCORD_BOT_TOKEN`. No message-content or other privileged gateway intents are required. Do not use a user account token. The channel ID is the Discord snowflake; choose a restricted organizer channel and confirm consent to publish aggregates (even aggregate counts can identify people in small groups).

Preview before sending (does not contact Discord):

```bash
python -m pulse.discord_notify --db private/verification.db --tournament cup --channel 123456789012345678
```

When the preview is approved, add `--send` to post once using the official Discord v10 HTTPS bot REST endpoint. Replace the example channel ID with your authorized channel. Messages contain the tournament alias and totals for recent/stale/awaiting/closed; no player aliases, session/key IDs, individual scores or review labels. Mentions are disabled. There are no automatic retries, reads, DMs, account links or enforcement. Discord responses are not stored; rate limiting and failures are reported without retry. A live bot token and channel were not configured or tested during development.

## Validation and limitations

```bash
python -m unittest discover -s tests -p test_tournament.py -v
```

Tests use temporary SQLite, synthetic signed windows with a stub scorer, local HTTP and a mocked Discord transport. No Windows capture, real participant dataset or Discord network integration is validated by them. The UI shows the latest stored assessment; it does not establish capture freshness, approve model policies, detect injected inputs, or authenticate player identities. No historical event log, automated alerts, multi-tenant accounts, public deployment, durable authenticated consent records or comprehensive deletion/backup policy are implemented. SQLite metadata is sensitive; restrict access and define retention before a pilot. Review and real-world testing remain required before any participant deployment.
