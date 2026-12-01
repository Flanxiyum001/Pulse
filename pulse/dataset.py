"""Labeled dataset recording, synthetic automated sessions and loading.

Layout (one pair of files per session):
    <root>/<session_id>.jsonl      window summaries (from the recorder)
    <root>/<session_id>.meta.json  label, pseudonymous participant, device...

Participant IDs must be pseudonymous codes like ``P01`` - never names,
Discord handles or emails. Keep the code-to-person mapping offline, and
never commit recordings (``data/`` and ``*.jsonl`` are git-ignored).

Usage:
    python -m pulse.dataset record --root data --participant P01 \
        --device desk-pc --condition ranked --minutes 10
    python -m pulse.dataset synth --root data --sessions 3 --minutes 5
    python -m pulse.dataset list --root data
"""
import argparse
import json
import random
import re
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from pulse.recorder import DEFAULT_WINDOW_S, WindowAggregator, write_summary

LABELS = ("human", "automated")
PARTICIPANT_RE = re.compile(r"^(P\d{2,4}|SYN-[a-z]+)$")
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


@dataclass(frozen=True)
class SessionMeta:
    session_id: str
    label: str
    participant: str
    device: str
    condition: str
    source: str  # "recorder" or "synthetic:<kind>"
    created: str
    consent: bool = False  # participant agreed at the recorder's prompt

    def validate(self) -> None:
        if self.label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}")
        if self.label == "human" and self.consent is not True:
            raise ValueError("human sessions require recorded consent")
        if not PARTICIPANT_RE.match(self.participant):
            raise ValueError("participant must be a pseudonymous code like P01")
        for name in ("device", "condition"):
            if not NAME_RE.match(getattr(self, name)):
                raise ValueError(f"{name} must be 1-32 letters, digits, - or _")


@dataclass(frozen=True)
class Window:
    meta: SessionMeta
    summary: dict


def _new_meta(label: str, participant: str, device: str, condition: str,
              source: str, consent: bool = False) -> SessionMeta:
    meta = SessionMeta(
        session_id=time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6],
        label=label, participant=participant, device=device,
        condition=condition, source=source,
        created=time.strftime("%Y-%m-%dT%H:%M:%S"), consent=consent)
    meta.validate()
    return meta


def _write_meta(root: Path, meta: SessionMeta) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / f"{meta.session_id}.meta.json").write_text(
        json.dumps(meta.__dict__, indent=2), encoding="utf-8")


def load_dataset(root: str | Path) -> list[Window]:
    """Load every session under ``root``; sessions without metadata are skipped."""
    windows: list[Window] = []
    for meta_path in sorted(Path(root).glob("*.meta.json")):
        meta = SessionMeta(**json.loads(meta_path.read_text(encoding="utf-8")))
        meta.validate()
        data_path = meta_path.with_name(meta.session_id + ".jsonl")
        if not data_path.exists():
            continue
        with data_path.open(encoding="utf-8") as f:
            windows.extend(Window(meta, json.loads(line)) for line in f if line.strip())
    return windows


# --------------------------------------------------------------------------
# Synthetic automated input
# --------------------------------------------------------------------------

class _Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def _bot_events(kind: str, rng: random.Random, duration_ms: float
                ) -> Iterator[tuple[float, str, tuple]]:
    """Yield (time_ms, "mouse"|"key", args) for a simple automation strategy.

    macro:  fixed delays and steps (cheap macro tools)
    jitter: uniform random delays/steps (a bot that "adds noise")
    smooth: constant-rate interpolated aim paths with typed bursts
    minjerk: human-shaped (minimum-jerk) strokes with noise - the hard case
    """
    t = 0.0
    key = 0
    while t < duration_ms:
        if kind == "macro":
            t += 8
            yield t, "mouse", (4, -2)
            if int(t) % 400 == 0:
                yield t, "key", (key % 4, True)
                yield t + 60, "key", (key % 4, False)
                key += 1
        elif kind == "jitter":
            t += rng.uniform(2, 14)
            yield t, "mouse", (rng.randint(-6, 6), rng.randint(-6, 6))
            if rng.random() < 0.02:
                yield t, "key", (key % 4, True)
                yield t + rng.uniform(40, 120), "key", (key % 4, False)
                key += 1
        elif kind == "smooth":
            tx, ty = rng.uniform(-300, 300), rng.uniform(-300, 300)
            steps = rng.randint(20, 60)
            for _ in range(steps):
                t += 1000 / 125  # 125 Hz, perfectly paced
                yield t, "mouse", (round(tx / steps), round(ty / steps))
            for _ in range(rng.randint(0, 4)):
                t += 90
                yield t, "key", (key % 4, True)
                yield t + 75, "key", (key % 4, False)
                key += 1
            t += 150
        elif kind == "minjerk":
            # A "sophisticated" bot: textbook minimum-jerk aim strokes with
            # small random noise at a fixed 125 Hz. Meant to be hard to catch.
            tx, ty = rng.uniform(-300, 300), rng.uniform(-300, 300)
            steps = rng.randint(15, 45)
            prev = 0.0
            for i in range(1, steps + 1):
                tau = i / steps
                pos = 10 * tau ** 3 - 15 * tau ** 4 + 6 * tau ** 5
                frac, prev = pos - prev, pos
                t += 8
                yield t, "mouse", (round(tx * frac + rng.gauss(0, 0.7)),
                                   round(ty * frac + rng.gauss(0, 0.7)))
            if rng.random() < 0.5:
                t += rng.uniform(60, 140)
                yield t, "key", (key % 4, True)
                yield t + rng.uniform(60, 120), "key", (key % 4, False)
                key += 1
            t += rng.uniform(100, 300)
        else:
            raise ValueError(f"unknown synthetic kind {kind!r}")


SYNTH_KINDS = ("macro", "jitter", "smooth", "minjerk")


def synthesize_session(kind: str, seconds: float, seed: int,
                       window_s: float = DEFAULT_WINDOW_S) -> list[dict]:
    """Run a bot strategy through the real aggregator; return window summaries."""
    rng = random.Random(seed)
    clock = _Clock()
    agg = WindowAggregator(clock)
    events = sorted(_bot_events(kind, rng, seconds * 1000), key=lambda e: e[0])
    out: list[dict] = []
    boundary = window_s * 1000
    for t, kind_, args in events:
        while t >= boundary:
            clock.t = boundary
            out.append(agg.flush())
            boundary += window_s * 1000
        clock.t = t
        if kind_ == "mouse":
            agg.on_mouse(*args)
        else:
            agg.on_key(*args)
    clock.t = boundary
    out.append(agg.flush())
    return out


def write_synthetic(root: str | Path, kind: str, seconds: float, seed: int,
                    device: str = "synthetic") -> SessionMeta:
    root = Path(root)
    meta = _new_meta("automated", f"SYN-{kind}", device, kind,
                     f"synthetic:{kind}")
    _write_meta(root, meta)
    with (root / f"{meta.session_id}.jsonl").open("w", encoding="utf-8") as f:
        for s in synthesize_session(kind, seconds, seed):
            write_summary(f, s)
    return meta


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _cmd_record(args: argparse.Namespace,
                run_recorder: Callable[[list[str]], int] | None = None) -> int:
    root = Path(args.root)
    # Consent is given at the recorder's prompt; meta is only written if the
    # recorder ran (exit code 0), which requires that consent.
    meta = _new_meta("human", args.participant, args.device, args.condition,
                     "recorder", consent=True)
    if run_recorder is None:
        from pulse.recorder import main as run_recorder
    rec_args = ["--out", str(root / f"{meta.session_id}.jsonl"),
                "--window", str(args.window)]
    if args.minutes is not None:
        rec_args += ["--minutes", str(args.minutes)]
    root.mkdir(parents=True, exist_ok=True)
    code = run_recorder(rec_args)
    if code == 0:
        _write_meta(root, meta)
        print(f"Saved session {meta.session_id}")
    else:
        # Failed or empty captures must not become training sessions.
        (root / f"{meta.session_id}.jsonl").unlink(missing_ok=True)
    return code


def _cmd_synth(args: argparse.Namespace) -> int:
    kinds = SYNTH_KINDS if args.kind == "all" else (args.kind,)
    for kind in kinds:
        for i in range(args.sessions):
            m = write_synthetic(args.root, kind, args.minutes * 60, seed=args.seed + i)
            print(f"{kind}: {m.session_id}")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    counts: dict[tuple[str, str], int] = {}
    for w in load_dataset(args.root):
        k = (w.meta.label, w.meta.participant)
        counts[k] = counts.get(k, 0) + 1
    for (label, participant), n in sorted(counts.items()):
        print(f"{label:10} {participant:12} {n:6} windows")
    if not counts:
        print("No sessions found.")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Pulse dataset tools")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("record", help="record a labeled human session (Windows)")
    r.add_argument("--root", default="data")
    r.add_argument("--participant", required=True, help="pseudonymous code, e.g. P01")
    r.add_argument("--device", required=True, help="e.g. desk-pc, laptop")
    r.add_argument("--condition", required=True, help="e.g. ranked, aim-trainer, chat")
    r.add_argument("--minutes", type=float, default=None)
    r.add_argument("--window", type=float, default=DEFAULT_WINDOW_S)

    s = sub.add_parser("synth", help="generate automated comparison sessions")
    s.add_argument("--root", default="data")
    s.add_argument("--kind", choices=SYNTH_KINDS + ("all",), default="all")
    s.add_argument("--sessions", type=int, default=3)
    s.add_argument("--minutes", type=float, default=5)
    s.add_argument("--seed", type=int, default=0)

    ls = sub.add_parser("list", help="summarize what is in a dataset")
    ls.add_argument("--root", default="data")

    args = p.parse_args(argv)
    try:
        return {"record": _cmd_record, "synth": _cmd_synth,
                "list": _cmd_list}[args.cmd](args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
