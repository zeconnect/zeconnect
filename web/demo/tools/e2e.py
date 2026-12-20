#!/usr/bin/env python3
"""e2e.py SITE_DIR MAILBOX_BIN_DIR: the demo in headless Chrome, by clicks.

SITE_DIR is web/demo/tools/build.sh's output built with --features
dev-relay; MAILBOX_BIN_DIR holds zeconnect-mailbox and zeconnect-ohttp-relay, which
then listen on their own loopback ports; "deployed" instead leaves the pages on
their default route (site built without dev-relay).
Through chromedriver (CHROMEDRIVER, default chromedriver) it opens the table,
seats two guests, each in its own tab from the table's seat link, checks
that each guest's code is the one on their seat, brings the bill, approves
one request and declines the other, plays the guessing game, then runs the
playground's example and its two "try breaking it" edits. Exits 0 when every
step saw what the pages promise; otherwise 1, naming the step.
"""
import functools
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request

TIMEOUT = 240
GUESTS = [("Tony", True), ("Josh", False)]
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"


class Failed(Exception):
    pass


def bound(cmd, name):
    """Starts `cmd`, which names the port it bound on stderr ("… on 127.0.0.1:<port>")."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for line in p.stderr:
        m = re.search(r" on 127\.0\.0\.1:(\d+)", line)
        if m:
            threading.Thread(target=lambda: [None for _ in p.stderr], daemon=True).start()
            return p, int(m.group(1))
    raise Failed(f"{name} exited before it listened")


class Quiet(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map,
                      ".wasm": "application/wasm", ".js": "text/javascript"}

    def log_message(self, *args):
        pass


class Driver:
    """The few WebDriver calls the test makes."""

    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        caps = {"alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {
            "args": ["--headless=new", "--no-sandbox", "--disable-gpu", "--window-size=1440,900",
                     "--disable-background-timer-throttling", "--disable-renderer-backgrounding"]}}}
        self.sid = self.call("POST", "/session", {"capabilities": caps})["sessionId"]

    def call(self, method, path, body=None):
        data = json.dumps(body if body is not None else {}).encode() if method == "POST" else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)["value"]
        except urllib.error.HTTPError as e:
            raise Failed(f"webdriver {method} {path}: {e.read().decode()[:300]}")

    def s(self, path, method="POST", body=None):
        return self.call(method, f"/session/{self.sid}{path}", body)

    def js(self, script, *args):
        return self.s("/execute/sync", body={"script": script, "args": list(args)})

    def go(self, url):
        self.s("/url", body={"url": url})

    def new_tab(self):
        h = self.s("/window/new", body={"type": "tab"})["handle"]
        self.switch(h)
        return h

    def switch(self, handle):
        self.s("/window", body={"handle": handle})

    def handle(self):
        return self.s("/window", method="GET")

    def click(self, css):
        el = self.s("/element", body={"using": "css selector", "value": css})[ELEMENT]
        self.s(f"/element/{el}/click")

    def type(self, css, text):
        el = self.s("/element", body={"using": "css selector", "value": css})[ELEMENT]
        self.s(f"/element/{el}/value", body={"text": text})

    def until(self, what, script, *args, end):
        while time.monotonic() < end:
            v = self.js(script, *args)
            if v:
                return v
            time.sleep(0.3)
        raise Failed(f"timed out: {what}")

    def shot(self, name):
        """Saves a screenshot to $SHOTS/<name>.png when SHOTS names a directory."""
        if os.environ.get("SHOTS"):
            import base64
            with open(os.path.join(os.environ["SHOTS"], f"{name}.png"), "wb") as f:
                f.write(base64.b64decode(self.s("/screenshot", method="GET")))

    def quit(self):
        try:
            self.s("", method="DELETE")
        except Exception:
            pass


def text(sel):
    return f"return document.querySelector({json.dumps(sel)})?.textContent ?? '';"


def visible(sel):
    return f"const e = document.querySelector({json.dumps(sel)}); return !!e && !e.closest('[hidden]');"


def run(site, bins):
    end = time.monotonic() + TIMEOUT
    procs = []
    try:
        if bins == "deployed":
            q = ""
        else:
            q = local(bins, procs)
        handler = functools.partial(Quiet, directory=site)
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        sp = server.server_address[1]
        cport = free_port()
        cd = subprocess.Popen([os.environ.get("CHROMEDRIVER", "chromedriver"), f"--port={cport}"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(cd)
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{cport}/status", timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        d = Driver(cport)
        try:
            steps(d, f"http://127.0.0.1:{sp}/", q, end)
        except Failed as e:
            seen = d.js("return document.body.innerText.replace(/\\s+/g, ' ').slice(0, 400);")
            raise Failed(f"{e}; the page in front shows: {seen}")
        finally:
            d.quit()
        server.shutdown()
    finally:
        for p in procs:
            p.kill()
            p.wait()


def local(bins, procs):
    """Starts a mailbox and a relay on loopback; returns the query string naming their route."""
    mailbox = subprocess.Popen([os.path.join(bins, "zeconnect-mailbox"), "127.0.0.1:0"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    procs.append(mailbox)
    keys_hash = mailbox.stdout.readline().strip().removeprefix("keys_hash ")
    mp = None
    for line in mailbox.stderr:
        m = re.search(r" on 127\.0\.0\.1:(\d+)", line)
        if m:
            mp = int(m.group(1))
            threading.Thread(target=lambda: [None for _ in mailbox.stderr], daemon=True).start()
            break
    if not mp or len(keys_hash) != 64:
        raise Failed("the mailbox did not start")
    relay, rp = bound([os.path.join(bins, "zeconnect-ohttp-relay"), "127.0.0.1:0",
                       f"http://127.0.0.1:{mp}/.well-known/ohttp-gateway"], "zeconnect-ohttp-relay")
    procs.append(relay)
    return f"?relay=http://127.0.0.1:{mp}&ohttp=http://127.0.0.1:{rp}/&keysHash={keys_hash}"


def free_port():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def steps(d, site, q, end):
    d.go(site + "index.html" + q)
    table = d.handle()
    tabs, previous = {}, ""
    for name, _ in GUESTS:
        d.switch(table)
        link = d.until(f"a seat link for {name}", f"const h = document.getElementById('qr').href || ''; return h && h !== {json.dumps(previous)} ? h : '';", end=end)
        previous = link
        if "#zeconnect1:" not in link or "wallet.html" not in link:
            raise Failed(f"seat link is not a wallet link with an offer: {link[:80]}")
        d.shot(f"1-table-offer-{name}")
        tabs[name] = d.new_tab()
        d.go(link)
        d.until(f"{name}'s name field", visible("#nameInput"), end=end)
        d.type("#nameInput", name)
        d.click("#nameBtn")
        d.until(f"{name}'s code", visible("#confirm"), end=end)
        d.shot(f"2-wallet-code-{name}")
        code = d.js(text("#code"))
        d.switch(table)
        seat = d.until(f"{name}'s seat", f"return [...document.querySelectorAll('.seat:not(.empty)')].map(s => s.textContent).find(t => t.includes({json.dumps(name)})) ?? '';", end=end)
        if code not in seat:
            raise Failed(f"{name}'s wallet shows {code}, the seat shows {seat!r}")
        print(f"e2e: {name} seated, code {code} on both screens")
        d.switch(tabs[name])
        d.click("#matchBtn")
        d.until(f"{name} seated", f"return document.getElementById('waitTitle').textContent.startsWith('Seated');", end=end)

    d.switch(table)
    d.until("the bill button", "return !document.getElementById('billBtn').disabled;", end=end)
    d.shot("3-table-seated")
    d.click("#billBtn")
    codes = d.until("request codes on the seats", "const t = [...document.querySelectorAll('.seat:not(.empty)')].map(s => s.textContent); return t.every(x => /request code [0-9A-Z]{4}$/.test(x)) ? t : null;", end=end)
    for name, approve in GUESTS:
        d.switch(tabs[name])
        d.until(f"{name}'s approval screen", visible("#approve"), end=end)
        d.shot(f"4-wallet-approve-{name}")
        payees = d.js(text("#payees"))
        for want in ("Kitchen", "0.12 ZEC", "Waiter tip", "0.02 ZEC", "Street band", "0.01 ZEC", "Total", "0.15 ZEC"):
            if want not in payees:
                raise Failed(f"{name}'s approval screen lacks {want!r}: {payees!r}")
        rc = d.js(text("#reqCode"))
        if not any(name in c and f"request code {rc}" in c for c in codes):
            raise Failed(f"{name}'s request code {rc} is not on their seat: {codes}")
        d.click("#approveBtn" if approve else "#declineBtn")
        d.until(f"{name}'s answer sent", f"return document.getElementById('waitTitle').textContent === {json.dumps('Approved' if approve else 'Declined')};", end=end)
        print(f"e2e: {name} {'approved' if approve else 'declined'}, request code {rc} on both screens")

    d.switch(table)
    d.until("the game", visible("#grid"), end=end)
    states = d.js("return [...document.querySelectorAll('.seat:not(.empty)')].map(s => s.textContent);")
    if not any("Tony" in s and "Approved · demo wallet, nothing sent" in s for s in states) or not any("Josh" in s and "Answered declined" in s for s in states):
        raise Failed(f"the seats do not show the answers: {states}")
    blobs = d.js("return document.querySelectorAll('#grid .blob').length;")
    if blobs != 4:
        raise Failed(f"the game shows {blobs} messages, not 4 (2 requests, 2 answers)")
    d.shot("5-game")
    d.click("#grid .blob")
    labels = d.until("the reveal", "return document.getElementById('gameKicker').textContent === 'THE REVEAL' ? [...document.querySelectorAll('#grid .blob b')].map(b => b.textContent) : null;", end=end)
    if sorted(labels) != sorted(["Tony → pay request", "Tony ← result", "Josh → pay request", "Josh ← result"]):
        raise Failed(f"the reveal labels are {labels}")
    if d.js("return document.querySelectorAll('#grid .blob.hit').length;") != 1:
        raise Failed("the reveal does not mark exactly one payment")
    d.shot("6-reveal")
    build = d.js("return document.getElementById('buildLink').href;")
    if not build.endswith("play.html" + q):
        raise Failed(f"the playground link drops the route: {build}")
    print("e2e: game revealed 4 messages, one marked as the payment")

    play(d, site + "play.html" + q, end, None, "notBuilt approved in a demo wallet, which holds no funds")
    play(d, site + "play.html" + q, end, ("kitchen, 12_000_000n", '"t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU", 12_000_000n'), "NotShielded")
    play(d, site + "play.html" + q, end, ("kitchen, 12_000_000n", "kitchen, 60_000_000n"), 'Amount("total above limit")')


def play(d, url, end, edit, want):
    """Opens the playground, runs its example or the example with one edit, and waits for `want` in its output."""
    d.go(url)
    d.until("the playground", "return !!document.getElementById('code').value;", end=end)
    if edit:
        d.js("const c = document.getElementById('code'); c.value = c.value.replace(arguments[0], arguments[1]); return true;", *edit)
    d.click("#run")
    while time.monotonic() < end:
        out = d.js(text("#out"))
        if want in out:
            d.shot("7-playground" + ("-edit" + str(len(want)) if edit else ""))
            print(f"e2e: playground {'example' if not edit else 'edit ' + edit[1][:20]} -> {want}")
            d.until("the run to finish", "return !document.getElementById('run').disabled;", end=end)
            return
        if d.js("return [...document.querySelectorAll('#wbody button')].some(b => b.textContent === 'The codes match');"):
            d.js("[...document.querySelectorAll('#wbody button')].find(b => b.textContent === 'The codes match').click();")
        if d.js("return [...document.querySelectorAll('#wbody button')].some(b => b.textContent === 'Approve and pay');"):
            d.js("[...document.querySelectorAll('#wbody button')].find(b => b.textContent === 'Approve and pay').click();")
        if "›" in out and "err" in d.js("return document.querySelector('#out .err')?.className ?? '';") and want not in out:
            raise Failed(f"the playground printed {out!r}, not {want!r}")
        time.sleep(0.3)
    raise Failed(f"timed out: playground output {want!r}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: e2e.py SITE_DIR MAILBOX_BIN_DIR")
    try:
        run(sys.argv[1], sys.argv[2])
    except Failed as e:
        sys.exit(f"e2e: FAILED: {e}")
    print("e2e: passed")
