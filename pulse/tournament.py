"""Organizer-only tournament operations over the verification database."""
from pulse.session_attestation import _session
from pulse.verification_api import require

FRESH_SECONDS = 60
MAX_TOURNAMENTS = 50
MAX_PLAYERS = 200
STATUSES = ("recent", "stale", "awaiting", "closed")


def create(store, tournament_id):
    require(_session(tournament_id))
    with store.transaction() as db:
        require(db.execute("SELECT count(*) FROM tournaments").fetchone()[0] < MAX_TOURNAMENTS, 409, "tournament_capacity")
        require(not db.execute("SELECT 1 FROM tournaments WHERE id=?", (tournament_id,)).fetchone(), 409, "tournament_exists")
        db.execute("INSERT INTO tournaments VALUES (?)", (tournament_id,))


def register(store, tournament_id, player_id, session_id, *, consent=False):
    require(all(_session(x) for x in (tournament_id, player_id, session_id)))
    require(consent is True, 400, "consent_required")
    with store.transaction() as db:
        require(db.execute("SELECT 1 FROM tournaments WHERE id=?", (tournament_id,)).fetchone(), 404, "unknown_tournament")
        require(db.execute("""SELECT 1 FROM sessions s JOIN keys k ON s.key_id=k.id
            WHERE s.id=? AND s.active=1 AND k.active=1""", (session_id,)).fetchone(), 403, "session_not_authorized")
        require(db.execute("SELECT count(*) FROM tournament_players WHERE tournament_id=?", (tournament_id,)).fetchone()[0] < MAX_PLAYERS, 409, "player_capacity")
        require(not db.execute("""SELECT 1 FROM tournament_players WHERE session_id=?
            OR (tournament_id=? AND player_id=?)""", (session_id, tournament_id, player_id)).fetchone(), 409, "player_or_session_exists")
        db.execute("""INSERT INTO tournament_players(tournament_id,player_id,session_id,consent_at)
            VALUES (?,?,?,?)""", (tournament_id, player_id, session_id, store.now()))


def acknowledge(store, tournament_id, player_id, receipt_seq):
    require(_session(tournament_id) and _session(player_id) and type(receipt_seq) is int and 0 < receipt_seq <= 2**63-1)
    with store.transaction() as db:
        changed = db.execute("""UPDATE tournament_players SET reviewed_seq=?
            WHERE tournament_id=? AND player_id=? AND receipt_seq=?""",
            (receipt_seq, tournament_id, player_id, receipt_seq)).rowcount
        require(changed == 1, 409, "receipt_changed_or_missing")


def remove(store, tournament_id, player_id):
    """Withdraw consent: remove roster/evidence and close the bound session."""
    require(_session(tournament_id) and _session(player_id))
    with store.transaction() as db:
        row = db.execute("SELECT session_id FROM tournament_players WHERE tournament_id=? AND player_id=?",
                         (tournament_id, player_id)).fetchone()
        require(row is not None, 404, "unknown_player")
        db.execute("DELETE FROM tournament_players WHERE tournament_id=? AND player_id=?", (tournament_id, player_id))
        db.execute("UPDATE sessions SET active=0 WHERE id=?", (row[0],))
        db.execute("DELETE FROM pending WHERE session_id=?", (row[0],))
        db.execute("DELETE FROM participant_tokens WHERE session_id=?", (row[0],))


def list_tournaments(store):
    with store.transaction() as db:
        return [r[0] for r in db.execute("SELECT id FROM tournaments ORDER BY id")]


def roster(store, tournament_id):
    require(_session(tournament_id))
    with store.transaction() as db:
        require(db.execute("SELECT 1 FROM tournaments WHERE id=?", (tournament_id,)).fetchone(), 404, "unknown_tournament")
        rows = db.execute("""SELECT p.player_id,p.session_id,p.accepted_at,p.label,p.receipt_seq,
            p.reviewed_seq,s.active,k.active FROM tournament_players p
            JOIN sessions s ON p.session_id=s.id JOIN keys k ON s.key_id=k.id
            WHERE p.tournament_id=? ORDER BY p.player_id""", (tournament_id,)).fetchall()
        now = store.now()
    result = []
    for player, session, at, label, seq, reviewed, session_active, key_active in rows:
        status = ("closed" if not session_active or not key_active else
                  "awaiting" if at is None else
                  "recent" if 0 <= now-at < FRESH_SECONDS else "stale")
        result.append({"player_id": player, "session_id": session, "status": status,
                       "accepted_at": at, "label": label, "receipt_seq": seq,
                       "acknowledged": bool(seq and seq == reviewed)})
    return result


def summarize_rows(tournament_id, rows):
    counts = {status: 0 for status in STATUSES}
    for row in rows:
        counts[row["status"]] += 1
    return {"tournament_id": tournament_id, "total": len(rows), **counts,
            "pending_review": sum(row["label"] == "needs_review" and not row["acknowledged"]
                                  and row["status"] == "recent" for row in rows)}


def summary(store, tournament_id):
    return summarize_rows(tournament_id, roster(store, tournament_id))
