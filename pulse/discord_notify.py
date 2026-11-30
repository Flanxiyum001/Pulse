"""Explicit, one-shot Discord bot summary via the official HTTPS REST API."""
import argparse
import http.client
import json
import os
import re

from pulse.tournament import summary
from pulse.verification_api import Store, Rejected


def payload(counts):
    content = (
        f"Pulse tournament summary — {counts['tournament_id']}\n"
        f"Registered: {counts['total']} | Recent signed claim: {counts['recent']} | "
        f"Stale: {counts['stale']} | Awaiting: {counts['awaiting']} | Closed: {counts['closed']}\n"
        "Experimental cryptographic evidence only; not proof of humanity or cheating."
    )
    return {"content": content, "allowed_mentions": {"parse": []}}


def publish(channel, bot_token, counts, *, connect=http.client.HTTPSConnection):
    if not isinstance(channel, str) or not re.fullmatch(r"[0-9]{17,20}", channel):
        raise ValueError("Expected a Discord channel snowflake")
    if not isinstance(bot_token, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{20,256}", bot_token):
        raise ValueError("Set a valid Discord bot token")
    # Fixed destination; no redirects, automatic retries or token logging.
    conn = connect("discord.com", timeout=10)
    try:
        conn.request("POST", f"/api/v10/channels/{channel}/messages",
                     body=json.dumps(payload(counts)).encode("utf-8"),
                     headers={"Authorization": "Bot "+bot_token, "Content-Type": "application/json",
                              "User-Agent": "DiscordBot (https://github.com/Flanxiyum001/Pulse, 0.5)"})
        response = conn.getresponse()
        if response.status not in (200, 201):
            raise RuntimeError(f"Discord rejected request (HTTP {response.status}); no automatic retry")
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--tournament", required=True)
    parser.add_argument("--channel", required=True)
    parser.add_argument("--send", action="store_true", help="Actually post to Discord; default is a local preview")
    args = parser.parse_args()
    try:
        counts = summary(Store(args.db), args.tournament)
        if args.send:
            publish(args.channel, os.environ.get("PULSE_DISCORD_BOT_TOKEN"), counts)
            print("Discord summary posted")
        else:
            print(payload(counts)["content"])
    except (Rejected, ValueError, RuntimeError, OSError, http.client.HTTPException) as exc:
        parser.error(str(exc) if isinstance(exc, (ValueError, RuntimeError)) else "Could not complete summary")


if __name__ == "__main__":
    main()
