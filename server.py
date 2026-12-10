"""A throwaway trial for hosting a page with a sign-in of its own.

It answers one question before anything real is built: on this host, and from the computer
the page will be shown on, does a session last while the page keeps asking for data? It
holds nothing. Signing in is one click, sets a cookie that lasts 30 days, and the page then
asks the server for a few bytes every four seconds and counts what comes back.

Settings, from the environment: PORT, which the host gives; TRIAL_SECRET, the key the
sessions are signed with, so that a restart of the server signs nobody out. Without it the
server makes a key at each start, and says so.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

COOKIE = "trial_session"
DAYS = 30
STARTED = int(time.time())
KEPT = bool(os.environ.get("TRIAL_SECRET"))
SECRET = (os.environ.get("TRIAL_SECRET") or secrets.token_hex(32)).encode()
BEATS = 0

HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
}

STYLE = "<style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#1c1c1c}button{font:inherit;padding:.5rem 1rem}td{padding:.15rem 1rem .15rem 0}.bad{color:#a40000}.good{color:#0a6b2d}li{font-size:14px}</style>"

SIGN_IN = f"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Hosting trial</title>{STYLE}
<h1>Hosting trial</h1>
<p>A throwaway page with nothing behind it. Signing in sets a cookie that lasts {DAYS} days.</p>
<form method="post" action="/sign-in"><button>Sign in</button></form>"""

PAGE = f"""<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Hosting trial</title>{STYLE}
<h1>Hosting trial</h1>
<p id="verdict">Asking the server every four seconds…</p>
<table>
<tr><td>Signed in for</td><td id="for"></td></tr>
<tr><td>Checks answered</td><td id="ok">0</td></tr>
<tr><td>Checks failed</td><td id="failed">0</td></tr>
<tr><td>Longest wait between answers</td><td id="gap"></td></tr>
<tr><td>Server restarts seen</td><td id="restarts">0</td></tr>
<tr><td>The server's key</td><td id="key"></td></tr>
</table>
<p>What happened, kept in this browser:</p><ul id="log"></ul>
<form method="post" action="/sign-out"><button>Sign out</button></form>
<script>
"use strict";
const EVERY = 4000;
const kept = JSON.parse(localStorage.getItem("trial") || "null") || {{ since: Date.now(), ok: 0, failed: 0, gap: 0, restarts: 0, started: 0, last: 0, log: [] }};
function say(text) {{ kept.log.push(new Date().toLocaleTimeString() + " " + text); kept.log = kept.log.slice(-30); }}
function time(ms) {{ const s = Math.floor(ms / 1000); return Math.floor(s / 3600) + "h " + String(Math.floor(s / 60) % 60).padStart(2, "0") + "m " + String(s % 60).padStart(2, "0") + "s"; }}
function show(key) {{
  document.getElementById("for").textContent = time(Date.now() - kept.since);
  document.getElementById("ok").textContent = kept.ok;
  document.getElementById("failed").textContent = kept.failed;
  document.getElementById("gap").textContent = (kept.gap / 1000).toFixed(1) + " s";
  document.getElementById("restarts").textContent = kept.restarts;
  if (key !== undefined) document.getElementById("key").textContent = key ? "kept in a setting, so a restart signs nobody out" : "made at start, so a restart signs everyone out";
  const verdict = document.getElementById("verdict");
  verdict.textContent = kept.failed ? "Some checks failed. See below." : "Every check so far was answered.";
  verdict.className = kept.failed ? "bad" : "good";
  document.getElementById("log").replaceChildren(...kept.log.slice().reverse().map(line => Object.assign(document.createElement("li"), {{ textContent: line }})));
  localStorage.setItem("trial", JSON.stringify(kept));
}}
async function check() {{
  let key;
  try {{
    const answer = await fetch("/beat", {{ cache: "no-store", redirect: "manual" }});
    if (answer.status === 401) {{ kept.failed += 1; say("the server no longer knows this session (401)"); }}
    else if (!answer.ok) {{ kept.failed += 1; say("the server answered " + (answer.status || answer.type)); }}
    else {{
      const beat = await answer.json();
      key = beat.kept;
      if (kept.started && beat.started !== kept.started) {{ kept.restarts += 1; say("the server had restarted"); }}
      kept.started = beat.started;
      if (kept.last) kept.gap = Math.max(kept.gap, Date.now() - kept.last);
      kept.last = Date.now();
      kept.ok += 1;
    }}
  }} catch (error) {{ kept.failed += 1; say("no answer: " + error.message); }}
  show(key);
}}
if (!kept.log.length) say("signed in");
show();
check();
setInterval(check, EVERY);
</script>"""


def signed(issued: int) -> str:
    return f"{issued}.{hmac.new(SECRET, str(issued).encode(), hashlib.sha256).hexdigest()}"


def signed_in(header: str) -> bool:
    """Whether the request's cookies hold a session this server signed, not older than DAYS."""
    for part in header.split(";"):
        name, _, value = part.strip().partition("=")
        issued, _, _ = value.partition(".")
        if name == COOKIE and issued.isdigit() and hmac.compare_digest(value, signed(int(issued))):
            return time.time() - int(issued) < DAYS * 86400
    return False


class Handler(BaseHTTPRequestHandler):
    def answer(self, status: int, body: str, kind: str = "text/html; charset=utf-8", more: dict[str, str] | None = None) -> None:
        sent = body.encode()
        self.send_response(status)
        for name, value in {**HEADERS, "Content-Type": kind, "Content-Length": str(len(sent)), **(more or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(sent)

    def cookie(self, value: str, age: int) -> str:
        # Secure wherever the host serves it over HTTPS, which it says in this header.
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        return f"{COOKIE}={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax{secure}"

    def do_GET(self) -> None:  # noqa: N802
        global BEATS
        known = signed_in(self.headers.get("Cookie", ""))
        if self.path == "/healthz":
            return self.answer(200, "ok\n", "text/plain")
        if self.path == "/beat":
            if not known:
                return self.answer(401, json.dumps({"signed_in": False}), "application/json")
            BEATS += 1
            return self.answer(200, json.dumps({"now": int(time.time()), "started": STARTED, "beats": BEATS, "kept": KEPT}), "application/json")
        if self.path == "/":
            return self.answer(200, PAGE if known else SIGN_IN)
        self.answer(404, "Not here.\n", "text/plain")

    do_HEAD = do_GET  # noqa: N815

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/sign-in":
            return self.answer(303, "", more={"Location": "/", "Set-Cookie": self.cookie(signed(int(time.time())), DAYS * 86400)})
        if self.path == "/sign-out":
            return self.answer(303, "", more={"Location": "/", "Set-Cookie": self.cookie("", 0)})
        self.answer(404, "Not here.\n", "text/plain")

    def log_message(self, *arguments) -> None:
        pass


if __name__ == "__main__":
    place = (os.environ.get("TRIAL_HOST", "0.0.0.0"), int(os.environ.get("PORT", "10000")))
    print(f"Hosting trial on {place[0]}:{place[1]}. Sessions are signed with a key {'kept in TRIAL_SECRET' if KEPT else 'made at this start'}.", flush=True)
    ThreadingHTTPServer(place, Handler).serve_forever()
