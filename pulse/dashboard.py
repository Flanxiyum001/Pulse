"""Loopback organizer dashboard; secrets and roster operations stay server-side."""
import argparse
import base64
import hmac
import os
import re
import secrets
import sqlite3
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

from pulse import tournament
from pulse.verification_api import Store, Rejected, require, token

MAX_FORM = 4096


def text(value):
    return escape(str(value), quote=True)


def form(action, csrf, fields_html, button):
    return (f'<form method="post" action="{action}">'
            f'<input type="hidden" name="csrf" value="{text(csrf)}">'
            f'{fields_html}<button>{text(button)}</button></form>')


def hidden(name, value):
    return f'<input type="hidden" name="{name}" value="{text(value)}">'


def render(store, selected, csrf):
    ids = tournament.list_tournaments(store)
    if selected:
        rows = tournament.roster(store, selected)
    elif ids:
        selected = ids[0]
        rows = tournament.roster(store, selected)
    else:
        rows = []
    links = " ".join(f'<a href="/?{text(urlencode({"tournament": ident}))}">{text(ident)}</a>' for ident in ids)
    create = form("/create", csrf, '<label>Tournament alias <input name="tournament" maxlength="128" required></label>', "Create")
    content = ""
    if selected:
        selected_html = hidden("tournament", selected)
        register = form("/register", csrf, selected_html +
                        '<label>Player alias <input name="player" maxlength="128" required></label>'
                        '<label>Authorized session ID <input name="session" maxlength="128" required></label>'
                        '<label><input type="checkbox" name="consent" value="yes" required> Participant consent obtained for storing latest assessment status</label>',
                        "Register player")
        items = []
        for row in rows:
            common = selected_html + hidden("player", row["player_id"])
            review = ("Acknowledged" if row["acknowledged"] else
                      form("/acknowledge", csrf, common + hidden("seq", row["receipt_seq"]), "Acknowledge latest")
                      if row["receipt_seq"] else "—")
            removal = form("/remove", csrf, common, "Withdraw / close")
            label = {"human_like": "Human-like (experimental)", "needs_review": "Needs review",
                     "uncertain": "Uncertain", None: "—"}[row["label"]]
            items.append(f'<tr><td>{text(row["player_id"])}</td><td>{text(row["status"])}</td>'
                         f'<td>{text(label)}</td><td>{text(row["accepted_at"] if row["accepted_at"] is not None else "—")}</td>'
                         f'<td>{review}</td><td>{removal}</td></tr>')
        counts = tournament.summarize_rows(selected, rows)
        metrics = " · ".join(f'{text(k)}: {text(counts[k])}' for k in ("total", "recent", "stale", "awaiting", "closed", "pending_review"))
        content = (f'<h2>{text(selected)}</h2><p>{metrics}</p>{register}'
                   '<div class="scroll"><table><thead><tr><th>Player alias</th><th>Session evidence</th>'
                   '<th>Latest server assessment</th><th>Accepted (Unix UTC)</th><th>Manual review</th><th>Consent withdrawal</th>'
                   '</tr></thead><tbody>' + "".join(items) + '</tbody></table></div>')
    return ('<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>Pulse Tournament Console</title><style>'
            'body{font:16px system-ui,sans-serif;background:#101820;color:#edf5f2;margin:2rem auto;max-width:1100px;padding:0 1rem}'
            'a{color:#80dfb8} h1{letter-spacing:.04em} form{display:flex;gap:.6rem;flex-wrap:wrap;align-items:center;margin:.7rem 0}'
            'input,button{font:inherit;padding:.45rem;border-radius:.35rem} button{background:#b6f2d6;color:#152b23;border:0;cursor:pointer}'
            'label{display:flex;gap:.4rem;align-items:center} .scroll{overflow:auto} table{border-collapse:collapse;width:100%}'
            'th,td{padding:.6rem;text-align:left;border-bottom:1px solid #42545a} td form{margin:0} .note{color:#c2d3ce}'
            '</style><main><h1>PULSE / Tournament Console</h1>'
            '<p class="note">Experimental server assessments of signed input evidence, not proof of human presence or cheating. '
            'Recent means accepted in the last 60 seconds; refresh to update. Acknowledgement is not a clearance or ban.</p>'
            '<p><a href="/">Overview / refresh</a></p><h2>Tournaments</h2><nav>' + links + '</nav>' +
            create + content + '</main></html>')


def make_dashboard(store, password, port=8090):
    if not token(password):
        raise ValueError("Set a random dashboard password (32+ URL-safe characters)")
    csrf = secrets.token_urlsafe(32)
    expected_auth = b"Basic " + base64.b64encode(("organizer:"+password).encode("ascii"))

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, *args):
            pass

        def reply(self, status, body, *, location=None, auth=False, html=False):
            raw = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8" if html else "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Connection", "close")
            if auth:
                self.send_header("WWW-Authenticate", 'Basic realm="Pulse local organizer"')
            if location:
                self.send_header("Location", location)
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True

        def guard(self):
            host = f"127.0.0.1:{self.server.server_port}"
            require(self.headers.get_all("Host") == [host], 403, "invalid_host")
            values = self.headers.get_all("Authorization") or []
            require(len(values) == 1 and hmac.compare_digest(values[0].encode("utf-8"), expected_auth), 401, "unauthorized")
            return "http://"+host

        def do_GET(self):
            try:
                self.guard()
                url = urlsplit(self.path)
                require(url.path == "/" and not url.netloc and not url.scheme, 404, "unknown_page")
                query = parse_qs(url.query, keep_blank_values=True, max_num_fields=1)
                require(not query or set(query) == {"tournament"})
                selected = query["tournament"][0] if query else None
                self.reply(200, render(store, selected, csrf), html=True)
            except Rejected as exc:
                self.reply(exc.status, exc.reason, auth=exc.status == 401)
            except (ValueError, UnicodeError):
                self.reply(400, "invalid_request")
            except sqlite3.Error:
                self.reply(503, "storage_unavailable")

        def do_POST(self):
            try:
                origin = self.guard()
                require(self.headers.get_all("Origin") == [origin], 403, "invalid_origin")
                require(not self.headers.get_all("Transfer-Encoding"))
                require(self.headers.get_content_type() == "application/x-www-form-urlencoded", 415, "expected_form")
                lengths = self.headers.get_all("Content-Length") or []
                require(len(lengths) == 1 and re.fullmatch(r"[0-9]{1,8}", lengths[0]), 411, "length_required")
                size = int(lengths[0])
                require(0 < size <= MAX_FORM, 413, "body_size")
                raw = self.rfile.read(size)
                require(len(raw) == size)
                values = parse_qs(raw.decode("utf-8"), keep_blank_values=True, strict_parsing=True, max_num_fields=6)
                require(all(len(v) == 1 for v in values.values()))
                data = {k:v[0] for k,v in values.items()}
                require(hmac.compare_digest(data.pop("csrf", "").encode("utf-8"), csrf.encode("ascii")), 403, "invalid_csrf")
                expected = {"/create":{"tournament"}, "/register":{"tournament","player","session","consent"},
                            "/acknowledge":{"tournament","player","seq"}, "/remove":{"tournament","player"}}
                require(self.path in expected, 404, "unknown_page")
                require(set(data) == expected[self.path])
                tid = data["tournament"]
                if self.path == "/create":
                    tournament.create(store, tid)
                elif self.path == "/register":
                    tournament.register(store, tid, data["player"], data["session"], consent=data["consent"] == "yes")
                elif self.path == "/acknowledge":
                    require(re.fullmatch(r"[0-9]{1,19}", data["seq"]))
                    tournament.acknowledge(store, tid, data["player"], int(data["seq"]))
                else:
                    tournament.remove(store, tid, data["player"])
                self.reply(303, "Updated", location="/?"+urlencode({"tournament":tid}))
            except Rejected as exc:
                self.reply(exc.status, exc.reason, auth=exc.status == 401)
            except (ValueError, UnicodeError):
                self.reply(400, "invalid_request")
            except sqlite3.Error:
                self.reply(503, "storage_unavailable")

    return HTTPServer(("127.0.0.1", port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True)
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()
    password = os.environ.get("PULSE_DASHBOARD_PASSWORD")
    if not token(password):
        parser.error("Set PULSE_DASHBOARD_PASSWORD to a random URL-safe secret")
    with make_dashboard(Store(args.db), password, args.port) as server:
        print(f"Open http://127.0.0.1:{server.server_port}/ (username organizer)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
