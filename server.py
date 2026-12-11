"""The page's host: holds what the pipeline publishes, for people who are somewhere else.

It knows nothing of the pipeline. The pipeline's machine sends it the page as files, with a
key, and whoever signs in with the passphrase gets those files. Everything is held in
memory, so after a restart it holds nothing until the pipeline has sent it all again, which
the pipeline does by itself.

Settings, from the environment:
  PORT               where to listen, which the hosting service gives
  PAGE_PASSPHRASE    what a person types to sign in, at least 12 characters
  PAGE_PUBLISH_KEY   what the pipeline's machine sends with each file, at least 32 characters

It uses the standard library only, so it runs wherever Python does: python server.py
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote

PASSPHRASE, KEY = "PAGE_PASSPHRASE", "PAGE_PUBLISH_KEY"
MIN_PASSPHRASE, MIN_KEY = 12, 32
COOKIE = "page_session"
# How long a sign-in lasts in one browser.
DAYS = 30
# Wrong passphrases from anyone, before everyone waits: a guesser gets this many a minute.
TRIES, TRIES_SECONDS = 5, 60
# One file, and all of them together: what fits in the memory of a small machine.
MAX_FILE, MAX_HELD = 32 * 1024 * 1024, 128 * 1024 * 1024
PUBLISH = "/_publish"
INDEX, STATE, BEAT, LOG, EVIDENCE = "index.html", "state.json", "beat.json", "log.json", "evidence"
TEXT = {".html": "text/html; charset=utf-8", ".json": "application/json; charset=utf-8"}
IMAGES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}
CLIP = {".mp4": "video/mp4"}
BYTE_RANGE = re.compile(r"bytes=(\d{0,18})-(\d{0,18})")
# The page loads nothing from anywhere else, and asks only this server.
CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; media-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

SHELL = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Agent pipeline</title>
<style>
:root {{ --bg: #f7f7f8; --panel: #ffffff; --line: #c9c9d1; --text: #1c1c21; --muted: #5a5a64; --accent: #4f5bd5; --on-accent: #ffffff; --bad: #b02f28; }}
@media (prefers-color-scheme: dark) {{
  :root {{ --bg: #111114; --panel: #18181c; --line: #4a4a55; --text: #e8e8ec; --muted: #b0b0bb; --accent: #8f98ff; --on-accent: #111114; --bad: #f07a71; }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 20px; background: var(--bg); color: var(--text);
  font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, Roboto, "Helvetica Neue", Arial, sans-serif;
}}
main {{ width: 100%; max-width: 340px; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 24px; }}
h1 {{ font-size: 16px; margin: 0 0 16px; }}
p {{ margin: 0 0 12px; color: var(--muted); }}
p.bad {{ color: var(--bad); }}
label {{ display: block; margin-bottom: 6px; font-weight: 600; }}
input, button {{ font: inherit; width: 100%; padding: 9px 10px; border-radius: 6px; }}
input {{ border: 1px solid var(--muted); background: var(--bg); color: var(--text); margin-bottom: 14px; }}
button {{ border: 0; background: var(--accent); color: var(--on-accent); font-weight: 600; cursor: pointer; }}
:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; }}
</style>
</head>
<body>
<main>
<h1>Agent pipeline</h1>
{body}
</main>
</body>
</html>
"""
FORM = """{said}<form method="post" action="/sign-in">
<label for="passphrase">Passphrase</label>
<input id="passphrase" name="passphrase" type="password" autocomplete="current-password" required autofocus{wrong}>
<button>Sign in</button>
</form>"""
WRONG = '<p class="bad" id="said" role="alert">That passphrase isn\'t right.</p>\n'
WAIT = '<p class="bad" id="said" role="alert">Too many wrong tries. Wait a minute, then try again.</p>\n'
# It asks every few seconds whether the page has come, and only then loads again, so someone reading it isn't started over.
EMPTY = """<p>Nothing is published here yet. The page shows up by itself once the pipeline's machine is awake and publishing.</p>
<script>
setInterval(async () => {
  try { if ((await fetch("beat.json", { cache: "no-store" })).ok) location.reload(); } catch (error) {}
}, 5000);
</script>"""


def form(said: str = "") -> str:
    """The sign-in form, with what went wrong at the last try said before it and tied to the field."""
    return FORM.format(said=said, wrong=' aria-invalid="true" aria-describedby="said"' if said else "")


def place(path: str) -> str | None:
    """The name a file of the page is held under, from its address: the app, its files of
    data, or a screenshot or clip under evidence/. None for anything else, so nothing but the
    page can be put here or asked for."""
    parts = [unquote(part) for part in path.strip("/").split("/")]
    if parts in ([INDEX], [STATE], [BEAT], [LOG]):
        return parts[0]
    if len(parts) != 4 or parts[0] != EVIDENCE or any(not part or part.startswith(".") or "/" in part or "\\" in part for part in parts):
        return None
    return "/".join(parts) if os.path.splitext(parts[3])[1].lower() in (*IMAGES, *CLIP) else None


def byte_range(asked: str, size: int) -> tuple[int, int, int]:
    """What a Range header gets of a file this long: the status, then the first and last
    byte to send. Anything but one range of bytes gets the whole file, as if nothing was
    asked, and a range the file doesn't reach gets 416."""
    whole, found = (200, 0, size - 1), BYTE_RANGE.fullmatch(asked.strip())
    if not found or not (found[1] or found[2]):
        return whole
    # Only an end means the last so many bytes.
    first = int(found[1]) if found[1] else max(0, size - int(found[2]))
    last = min(int(found[2]), size - 1) if found[1] and found[2] else size - 1
    if first >= size:
        return 416, 0, -1
    return (206, first, last) if first <= last else whole


class Held:
    """One file of the page: its bytes, their hash, and for text a smaller copy to send."""

    def __init__(self, body: bytes, text: bool):
        self.body, self.sha = body, hashlib.sha256(body).hexdigest()
        packed = gzip.compress(body, 6) if text else body
        self.packed = packed if len(packed) < len(body) else None


class Host:
    """What is held, and who may put it here or read it."""

    def __init__(self, passphrase: str, key: str):
        if len(passphrase) < MIN_PASSPHRASE or len(key) < MIN_KEY:
            raise ValueError(
                f"{PASSPHRASE} needs at least {MIN_PASSPHRASE} characters and {KEY} at least {MIN_KEY}. Set both before the host starts."
            )
        self.passphrase, self.key = passphrase.encode(), key.encode()
        # Made from the two settings, so a restart signs nobody out, and changing either signs everyone out.
        self.signing = hmac.new(self.key, b"session " + self.passphrase, hashlib.sha256).digest()
        # Told to the pipeline with every answer, which is how it learns that a restart emptied this.
        self.started = time.time_ns()
        self.files: dict[str, Held] = {}
        self.wrong: deque[float] = deque()
        self.lock = threading.Lock()

    def put(self, name: str, body: bytes) -> bool:
        """Holds the file, unless that would be more than fits."""
        with self.lock:
            others = sum(len(held.body) for other, held in self.files.items() if other != name)
            if others + len(body) > MAX_HELD:
                return False
            self.files[name] = Held(body, os.path.splitext(name)[1] in TEXT)
            return True

    def drop(self, name: str) -> None:
        with self.lock:
            self.files.pop(name, None)

    def get(self, name: str) -> Held | None:
        with self.lock:
            return self.files.get(name)

    def holds(self) -> dict:
        with self.lock:
            return {"started": self.started, "files": {name: held.sha for name, held in self.files.items()}}

    def sent_by_the_pipeline(self, authorization: str) -> bool:
        return hmac.compare_digest(authorization.encode(), b"Bearer " + self.key)

    def session(self, issued: int) -> str:
        return f"{issued}.{hmac.new(self.signing, str(issued).encode(), hashlib.sha256).hexdigest()}"

    def signed_in(self, cookies: str) -> bool:
        for part in cookies.split(";"):
            name, _, value = part.strip().partition("=")
            issued = value.partition(".")[0]
            if name == COOKIE and issued.isdigit() and hmac.compare_digest(value, self.session(int(issued))):
                return time.time() - int(issued) < DAYS * 86400
        return False

    def right(self, passphrase: str) -> bool | None:
        """Whether that is the passphrase. None when there were too many wrong tries lately, and then it isn't looked at."""
        with self.lock:
            while self.wrong and self.wrong[0] < time.monotonic() - TRIES_SECONDS:
                self.wrong.popleft()
            if len(self.wrong) >= TRIES:
                return None
            if hmac.compare_digest(passphrase.encode(), self.passphrase):
                return True
            self.wrong.append(time.monotonic())
            return False


def handler(host: Host) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == PUBLISH:
                return self.told(host.holds()) if self.from_the_pipeline() else None
            if not host.signed_in(self.headers.get("Cookie", "")):
                # Only the front door shows the form. The page's own requests learn that the sign-in is over.
                return self.page(200, form()) if path == "/" else self.answer(401, b"", "text/plain")
            name = INDEX if path == "/" else place(path)
            held = host.get(name) if name else None
            if held is None:
                return self.page(200, EMPTY) if path == "/" else self.answer(404, b"", "text/plain")
            suffix = os.path.splitext(name)[1].lower()
            if suffix in CLIP:
                return self.clip(held.body, CLIP[suffix])
            if suffix in IMAGES:
                # A screenshot doesn't change once taken, and the page shows it again at every refresh.
                return self.answer(200, held.body, IMAGES[suffix], "private, max-age=600")
            if held.packed is not None and "gzip" in self.headers.get("Accept-Encoding", ""):
                return self.answer(200, held.packed, TEXT[suffix], more={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"})
            self.answer(200, held.body, TEXT[suffix], more={"Vary": "Accept-Encoding"})

        do_HEAD = do_GET  # noqa: N815

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/sign-in":
                return self.answer(404, b"", "text/plain")
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 < length <= 4096:
                return self.page(400, form())
            typed = parse_qs(self.rfile.read(length).decode("utf-8", "replace")).get("passphrase", [""])[0]
            right = host.right(typed)
            if not right:
                return self.page(429 if right is None else 401, form(WAIT if right is None else WRONG))
            # Secure wherever the page is reached over HTTPS, which the hosting service says in this header.
            secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
            cookie = f"{COOKIE}={host.session(int(time.time()))}; Path=/; Max-Age={DAYS * 86400}; HttpOnly; SameSite=Lax{secure}"
            self.answer(303, b"", "text/plain", more={"Location": "/", "Set-Cookie": cookie})

        def do_PUT(self) -> None:  # noqa: N802
            name = self.published()
            if name is None:
                return
            length = int(self.headers.get("Content-Length") or -1)
            if not 0 <= length <= MAX_FILE:
                # Unread, so the connection ends here.
                self.close_connection = True
                return self.answer(413, b"A file here can be 32 MB at most.\n", "text/plain")
            if not host.put(name, self.rfile.read(length)):
                return self.answer(413, b"All the page's files together can be 128 MB at most.\n", "text/plain")
            self.told({"started": host.started})

        def do_DELETE(self) -> None:  # noqa: N802
            name = self.published()
            if name is not None:
                host.drop(name)
                self.told({"started": host.started})

        def from_the_pipeline(self) -> bool:
            if host.sent_by_the_pipeline(self.headers.get("Authorization", "")):
                return True
            self.close_connection = True
            self.answer(403, b"", "text/plain")
            return False

        def published(self) -> str | None:
            """The file a request from the pipeline is about. Otherwise None, and the request is answered."""
            if not self.from_the_pipeline():
                return None
            path = self.path.split("?", 1)[0]
            name = place(path[len(PUBLISH) :]) if path.startswith(PUBLISH + "/") else None
            if name is None:
                self.close_connection = True
                self.answer(404, b"", "text/plain")
            return name

        def told(self, what: dict) -> None:
            self.answer(200, json.dumps(what).encode(), TEXT[".json"])

        def page(self, status: int, body: str) -> None:
            self.answer(status, SHELL.format(body=body).encode(), TEXT[".html"])

        def clip(self, body: bytes, kind: str) -> None:
            # A player asks for a clip in parts, and Safari plays none it can't get that way.
            status, first, last = byte_range(self.headers.get("Range", ""), len(body))
            ranges = {"Accept-Ranges": "bytes"}
            if status != 200:
                ranges["Content-Range"] = f"bytes {first}-{last}/{len(body)}" if status == 206 else f"bytes */{len(body)}"
            # No copy is kept, since a clip is asked for in parts, and a part kept as the whole would play as nothing.
            self.answer(status, body[first : last + 1], kind, more=ranges)

        def answer(self, status: int, body: bytes, kind: str, cache: str = "no-store", more: dict[str, str] | None = None) -> None:
            self.send_response(status)
            for name, value in {
                "Content-Type": kind,
                "Content-Length": str(len(body)),
                "Cache-Control": cache,
                **(more or {}),
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": CSP,
            }.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command == "HEAD":
                return
            try:
                self.wfile.write(body)
            except ConnectionError:
                # A player hangs up as soon as it has the part of a clip it wanted, which is nothing to report.
                pass

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            # A request every few seconds from the pipeline and from each open page would bury everything else.
            pass

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(host: Host, address: str, port: int) -> Server:
    return Server((address, port), handler(host))


if __name__ == "__main__":
    try:
        held = Host(os.environ.get(PASSPHRASE, ""), os.environ.get(KEY, ""))
    except ValueError as error:
        sys.exit(str(error))
    server = serve(held, "0.0.0.0", int(os.environ.get("PORT", "10000")))
    print(f"The page's host listens on port {server.server_address[1]} and holds nothing yet.", flush=True)
    server.serve_forever()
