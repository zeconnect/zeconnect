#!/usr/bin/env python3
"""e2e.py SITE_DIR MAILBOX_BIN_DIR: the demo in headless Chrome, by clicks.

SITE_DIR is web/demo/tools/build.sh's output built with --features
dev-relay; MAILBOX_BIN_DIR holds zeconnect-mailbox and zeconnect-ohttp-relay, which
then listen on their own loopback ports; "deployed" instead leaves the pages on
their default route (site built without dev-relay).
Through chromedriver (CHROMEDRIVER, default chromedriver) it opens the table,
seats four guests, each in its own tab from the table's seat link, checks
that each guest's code is the one on their seat, brings the bill, approves
one request and declines the other, plays the guessing game, then runs the
playground's example and its two "try breaking it" edits. Exits 0 when every
step saw what the pages promise; otherwise 1, naming the step.
"""
import fnmatch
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

TIMEOUT = 480
OFFER_SECS = 20  # the table's offerSecs: one seat's QR code expires unscanned first
ANSWER_SECS = 30  # the table's answerSecs: how long it waits for Nik, who never answers
# Each guest's choice: at the code screen "match" or "differ", then at the bill "approve" or "decline".
GUESTS = [("Tony", "approve"), ("Josh", "decline"), ("Nik", "differ"), ("Kamal", "approve")]
ANSWERED = [n for n, c in GUESTS if c != "differ"]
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


def header_rules(site, extra_connect):
    """The rules of SITE/_headers (path pattern, [(name, value)]), as a host applies them.
    extra_connect is added to the CSP's connect-src (a local mailbox and relay)."""
    rules, cur = [], None
    for line in open(os.path.join(site, "_headers")):
        if not line.strip() or line.startswith("#"):
            continue
        if not line[0].isspace():
            cur = (line.strip(), [])
            rules.append(cur)
            continue
        name, value = (x.strip() for x in line.split(":", 1))
        if name == "Content-Security-Policy" and extra_connect:
            value = value.replace("connect-src 'self'", "connect-src 'self' " + " ".join(extra_connect))
        cur[1].append((name, value))
    wasm = dict(dict(rules).get("/*.wasm", []))
    if wasm.get("Content-Type") != "application/wasm":
        raise Failed("_headers does not serve .wasm as application/wasm")
    return rules


class Quiet(http.server.SimpleHTTPRequestHandler):
    """The site's files with the headers of its _headers file (Content-Type comes from extensions_map)."""
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map,
                      ".wasm": "application/wasm", ".js": "text/javascript"}
    rules = []

    def end_headers(self):
        path = self.path.split("?", 1)[0]
        for pattern, headers in self.rules:
            if fnmatch.fnmatchcase(path, pattern):
                for name, value in headers:
                    if name != "Content-Type":
                        self.send_header(name, value)
        super().end_headers()

    def log_message(self, *args):
        pass


class Driver:
    """The few WebDriver calls the test makes."""

    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        caps = {"alwaysMatch": {"browserName": "chrome", "goog:chromeOptions": {
            "args": ["--headless=new", "--no-sandbox", "--disable-gpu", "--window-size=1440,900",
                     "--disable-background-timer-throttling", "--disable-renderer-backgrounding"]},
            "goog:loggingPrefs": {"browser": "ALL"}}}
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

    def csp(self, where):
        """Fails when the browser log of the tab in front holds a Content Security Policy refusal."""
        refused = [e["message"] for e in self.s("/se/log", body={"type": "browser"})
                   if "Content Security Policy" in e["message"] or "Refused to" in e["message"]]
        if refused:
            raise Failed(f"CSP refused something on {where}: {refused[0][:300]}")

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
            q, extra = "", []
        else:
            q = local(bins, procs)
            extra = [re.search(r"relay=([^&]+)", q).group(1), re.search(r"ohttp=([^&]+)", q).group(1).rstrip("/")]
        Quiet.rules = header_rules(site, extra)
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
            errors = [x["message"][:300] for x in d.s("/se/log", body={"type": "browser"}) if x.get("level") == "SEVERE"]
            raise Failed(f"{e}; the page in front shows: {seen}" + (f"; its console: {errors}" if errors else ""))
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
    q += ("&" if q else "?") + f"offerSecs={OFFER_SECS}&answerSecs={ANSWER_SECS}"
    d.go(site + "index.html" + q)
    table = d.handle()
    stale = d.until("the first seat link", "return document.getElementById('qr').href || '';", end=end)
    previous = d.until("a new seat link once the first expires", f"const h = document.getElementById('qr').href || ''; return h && h !== {json.dumps(stale)} ? h : '';", end=end)
    d.new_tab()
    d.go(stale)
    d.until("the stale link's name field", visible("#nameInput"), end=end)
    d.type("#nameInput", "Late")
    d.click("#nameBtn")
    d.until("the expired message", "return document.getElementById('waitTitle').textContent === \"This seat's code has expired\";", end=end)
    print(f"e2e: an unscanned seat code was replaced after {OFFER_SECS} s; the old one says it has expired")
    tabs = {}
    for name, choice in GUESTS:
        d.switch(table)
        link = d.until(f"a seat link for {name}", f"const h = document.getElementById('qr').href || ''; return h && h !== {json.dumps(previous)} ? h : '';", end=end)
        previous = link
        if "#zeconnect1:" not in link or "wallet.html" not in link:
            raise Failed(f"seat link is not a wallet link with an offer: {link[:80]}")
        d.shot(f"1-table-offer-{name}")
        tabs[name] = d.new_tab()
        d.go(link)
        d.until(f"{name}'s name field", visible("#nameInput"), end=end)
        if name == GUESTS[-1][0]:
            d.type("#nameInput", name + "\ue007")  # the keyboard's Enter key, as on a phone
        else:
            d.type("#nameInput", name)
            d.click("#nameBtn")
        d.until(f"{name}'s code", visible("#confirm"), end=end)
        d.shot(f"2-wallet-code-{name}")
        code = d.js(text("#code"))
        d.switch(table)
        seat = d.until(f"{name}'s seat", f"return [...document.querySelectorAll('.seat:not(.empty)')].map(s => s.textContent).find(t => t.includes({json.dumps(name)})) ?? '';", end=end)
        if code not in seat:
            raise Failed(f"{name}'s wallet shows {code}, the seat shows {seat!r}")
        d.csp("the table")
        print(f"e2e: {name} seated, code {code} on both screens")
        if name == GUESTS[0][0]:
            # The same seat link on a second phone: the seat is already taken.
            tabs["again"] = d.new_tab()
            d.go(link)
            d.until("the reused link's name field", visible("#nameInput"), end=end)
            d.type("#nameInput", "Again")
            d.click("#nameBtn")
            d.switch(table)
        d.switch(tabs[name])
        if choice == "differ":
            d.click("#differBtn")
            d.until(f"{name} not connected", "return document.getElementById('waitTitle').textContent === 'Not connected';", end=end)
        else:
            d.click("#matchBtn")
            d.until(f"{name} seated", "return document.getElementById('waitTitle').textContent.startsWith('Connected to');", end=end)
    d.switch(table)
    d.until("every seat taken", "return document.getElementById('centreTitle').textContent === 'Every seat is taken' && !document.getElementById('qr').href;", end=end)

    d.switch(table)
    d.until("the bill button", "return !document.getElementById('billBtn').disabled;", end=end)
    d.shot("3-table-seated")
    d.click("#billBtn")
    d.until("the bill sent on every seat", "const t = [...document.querySelectorAll('.seat:not(.empty)')].map(s => s.textContent); return t.length && t.every(x => x.endsWith('Bill sent · waiting for their phone'));", end=end)
    d.until("step 3 highlighted", "return document.getElementById('step3').className === 'now';", end=end)
    for name in ANSWERED:
        approve = dict(GUESTS)[name] == "approve"
        d.switch(tabs[name])
        d.until(f"{name}'s approval screen", visible("#approve"), end=end)
        d.csp(f"{name}'s wallet")
        d.shot(f"4-wallet-approve-{name}")
        payees = d.js(text("#payees"))
        for want in ("Kitchen", "0.12 ZEC", "Waiter tip", "0.02 ZEC", "Street band", "0.01 ZEC", "Total", "0.15 ZEC"):
            if want not in payees:
                raise Failed(f"{name}'s approval screen lacks {want!r}: {payees!r}")
        d.click("#approveBtn" if approve else "#declineBtn")
        d.until(f"{name}'s answer sent", f"return document.getElementById('waitTitle').textContent === {json.dumps('Approved' if approve else 'Declined')};", end=end)
        note = d.js("return document.getElementById('waitNote').textContent;")
        if ("Nothing was really paid" if approve else "Nothing was paid.") not in note:
            raise Failed(f"{name}'s answer screen does not say nothing was paid: {note!r}")
        print(f"e2e: {name} {'approved' if approve else 'declined'} the three payees")

    d.switch(tabs["again"])
    d.until("the reused link's message", "return document.getElementById('waitTitle').textContent === 'This seat is taken or its code expired';", end=end)
    print("e2e: a seat link opened twice says the seat is taken")
    d.switch(table)
    d.until("the game", visible("#grid"), end=end)
    if d.js("return document.getElementById('step4').className;") != "now":
        raise Failed("step 4 is not highlighted at the game")
    states = d.js("return [...document.querySelectorAll('.seat:not(.empty)')].map(s => s.textContent);")
    want_state = {"approve": "Approved · demo wallet, nothing sent", "decline": "Declined", "differ": "No answer from this phone"}
    for name, choice in GUESTS:
        if not any(s.startswith(name) and want_state[choice] in s for s in states):
            raise Failed(f"{name}'s seat does not say {want_state[choice]!r}: {states}")
    blobs = d.js("return document.querySelectorAll('#grid .blob').length;")
    if blobs != len(GUESTS) + len(ANSWERED):
        raise Failed(f"the game shows {blobs} messages, not {len(GUESTS)} requests and {len(ANSWERED)} answers")
    note = d.js(text("#gameNote"))
    if f"{len(GUESTS) + len(ANSWERED)} messages" not in note or f"{len(GUESTS)} bills, {len(ANSWERED)} answers" not in note:
        raise Failed(f"the game's count reads {note!r}")
    d.shot("5-game")
    d.click("#grid .blob")
    labels = d.until("the reveal", "return document.getElementById('gameKicker').textContent === 'THE REVEAL' ? [...document.querySelectorAll('#grid .blob b')].map(b => b.textContent) : null;", end=end)
    want_labels = [f"{n} → pay request" for n, _ in GUESTS] + [f"{n} ← result" for n in ANSWERED]
    if sorted(labels) != sorted(want_labels):
        raise Failed(f"the reveal labels are {labels}")
    if d.js("return document.querySelectorAll('#grid .blob.hit').length;") != 1:
        raise Failed("the reveal does not mark exactly one payment")
    d.shot("6-reveal")
    d.csp("the table")
    build = d.js("return document.getElementById('buildLink').href;")
    if not build.endswith("play.html" + q):
        raise Failed(f"the playground link drops the route: {build}")
    print(f"e2e: game revealed {blobs} messages, one marked as the payment; Nik's seat says no answer")

    play(d, site + "play.html" + q, end, None, "notBuilt approved in a demo wallet, which holds no funds")
    play(d, site + "play.html" + q, end, ("kitchen, 12_000_000n", '"t1Rv4exT7bqhZqi2j7xz8bUHDMxwosrjADU", 12_000_000n'), "NotShielded")
    play(d, site + "play.html" + q, end, ("kitchen, 12_000_000n", "kitchen, 60_000_000n"), 'Amount("total above limit")')
    places(d, site, q, end)


# The places page: (name on the big screen, view only, modules to tick on the phone).
PLACES = [("The box office", False, [1, 8]), ("Nightjar club", True, [1, 2]), ("Block explorer", True, [1, 2, 16])]


def press(d, place, label):
    """Clicks the button `label` of place `place` once it is enabled."""
    sel = f"#place{place} .actions button"
    d.until(f"{label!r} enabled", f"return [...document.querySelectorAll({json.dumps(sel)})].some(b => b.textContent === arguments[0] && !b.disabled && !b.hidden);", label, end=time.monotonic() + 60)
    d.js(f"[...document.querySelectorAll({json.dumps(sel)})].find(b => b.textContent === arguments[0]).click(); return true;", label)


def said(d, place, want, end):
    """Waits for a line containing `want` in the place's results; returns the results."""
    return d.until(f"{PLACES[place][0]} says {want!r}", f"const t = document.querySelector('#place{place} .out').innerText; return t.includes(arguments[0]) ? t : '';", want, end=end)


def places(d, site, q, end):
    """One phone, three places: pairing (two view only), choosing modules, each module's answer, a payment with
    its request code and status, a view-only refusal, the comparison, a withdrawal and a disconnect."""
    d.go(site + "places.html" + q)
    big = d.handle()
    phone = {}
    for i, (name, view_only, ticks) in enumerate(PLACES):
        d.switch(big)
        link = d.until(f"{name}'s link", f"return document.querySelector('#place{i} .qr')?.href || '';", end=end)
        phone[i] = d.new_tab()
        d.go(link)
        d.until(f"{name} named on the phone", f"return document.getElementById('nameTitle').textContent === {json.dumps('Connect to ' + name.lower())};", end=end)
        d.type("#nameInput", "Sam")
        d.click("#nameBtn")
        d.until(f"{name}'s code on the phone", visible("#confirm"), end=end)
        if d.js(visible("#viewOnlyNote")) != view_only:
            raise Failed(f"{name}: the phone's view-only note is {'missing' if view_only else 'shown'}")
        code = d.js(text("#code"))
        d.switch(big)
        shown = d.until(f"{name}'s code", f"return document.querySelector('#place{i} .code')?.textContent ?? '';", end=end)
        if shown != code:
            raise Failed(f"{name} shows {shown}, the phone {code}")
        d.switch(phone[i])
        d.click("#matchBtn")
        d.until(f"{name}'s access screen", visible("#access"), end=end)
        offered = d.js("return [...document.querySelectorAll('#choices input')].map(i => Number(i.value));")
        if d.js("return document.querySelectorAll('#choices input:checked').length;"):
            raise Failed(f"{name}: a module is ticked before the person chose")
        for bit in ticks:
            d.js("document.querySelector(`#choices input[value='${arguments[0]}']`).click(); return true;", bit)
        if 16 in ticks:
            d.js("document.getElementById('sinceDays').value = '30'; return true;")
        d.shot(f"8-places-access-{i}")
        d.click("#allowBtn")
        d.until(f"{name} connected", "return document.getElementById('waitTitle').textContent.startsWith('Connected to');", end=end)
        d.switch(big)
        said(d, i, "The phone shared:", end)
        print(f"e2e: {name} paired ({'view only' if view_only else 'can ask to pay'}), offered modules {sorted(offered)}, granted {ticks}")

    # The box office: can you afford it, four amounts a day, a ticket with its request code, its status, an address.
    press(d, 0, "Can you afford the 0.30 ZEC ticket?")
    said(d, 0, "0.30 ZEC? Yes", end)
    for amount, want in [("0.05", "Yes"), ("0.45", "Yes"), ("0.20", "Yes")]:
        press(d, 0, "Ask about another amount")
        said(d, 0, f"{amount} ZEC? {want}", end)
    press(d, 0, "Ask about another amount")
    said(d, 0, "0.12 ZEC? No answer: the phone answers at most 4 amounts a day", end)
    press(d, 0, "Sell you a ticket")
    asked = said(d, 0, "Request code", end)
    d.switch(phone[0])
    d.until("the ticket on the phone", visible("#approve"), end=end)
    rc = d.js(text("#requestCode"))
    if not rc or f"Request code {rc}" not in asked:
        raise Failed(f"the phone's request code {rc!r} is not the box office's: {asked!r}")
    d.click("#approveBtn")
    d.switch(big)
    said(d, 0, "Ticket approved", end)
    press(d, 0, "What became of the ticket payment?")
    said(d, 0, "approved, not sent", end)
    press(d, 0, "Your address, for refunds")
    said(d, 0, "Its own address for you:", end)
    print(f"e2e: box office: canPay yes x4 then limited, ticket code {rc} on both screens, approved, status read, address given")

    # The club: sign in twice (the same key), an address, a charge the binding refuses.
    for n in (1, 2):
        press(d, 1, "Sign in")
        d.switch(phone[1])
        d.until("the club's sign-in screen", visible("#signin"), end=end)
        if d.js(text("#signinOrigin")) != "https://nightjar.example":
            raise Failed("the sign-in screen does not name the club's origin")
        d.click("#signinBtn")
        d.switch(big)
        said(d, 1, "Welcome back" if n == 2 else "Signed in as key", end)
    press(d, 1, "Your address")
    said(d, 1, "Its own address for you:", end)
    press(d, 1, "Try to charge you")
    said(d, 1, "Refused before sending", end)
    print("e2e: club: signed in twice with one key, address given, a charge refused (view only)")

    # The explorer: thirty days of pretend history, an address, a sign-in with another key.
    press(d, 2, "Show your transactions")
    said(d, 2, "6 pretend transactions since", end)
    press(d, 2, "Your address")
    said(d, 2, "Its own address for you:", end)
    press(d, 2, "Sign in")
    d.switch(phone[2])
    d.until("the explorer's sign-in screen", visible("#signin"), end=end)
    d.click("#signinBtn")
    d.switch(big)
    said(d, 2, "Signed in as key", end)
    verdict = d.until("the verdict", "const t = document.getElementById('verdict').textContent; return t.startsWith('No.') ? t : '';", end=end)
    cells = d.js("return [...document.querySelectorAll('#rowAddress td, #rowKey td')].map(c => c.textContent);")
    addrs, keys = cells[:3], [c for c in cells[3:] if c != "—"]
    if len(set(addrs)) != 3 or len(keys) != 2 or len(set(keys)) != 2:
        raise Failed(f"the comparison does not show three addresses and two keys, all different: {cells}")
    d.shot("9-places-compare")
    print(f"e2e: three addresses and two sign-in keys, all different: {verdict[:40]}…")

    # The phone stops sharing the explorer's address, then disconnects from the club.
    d.switch(phone[2])
    d.js("[...document.querySelectorAll('#grants .grant')].find(g => g.textContent.startsWith('Your address')).querySelector('button').click(); return true;")
    d.switch(big)
    said(d, 2, "The phone stopped sharing: address", end)
    if not d.js("return [...document.querySelectorAll('#place2 .actions button')].find(b => b.textContent === 'Your address').disabled;"):
        raise Failed("the explorer's address button is live after the address was withdrawn")
    d.switch(phone[1])
    d.click("#disconnectBtn")
    d.until("the phone disconnected", "return document.getElementById('waitTitle').textContent === 'Disconnected';", end=end)
    d.switch(big)
    said(d, 1, "The phone disconnected", end)
    d.csp("the places")
    print("e2e: a withdrawn address and a disconnect reached the big screen")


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
            d.csp("the playground")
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
