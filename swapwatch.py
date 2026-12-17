#!/usr/bin/env python3
"""swapwatch — detect and announce on-chain BTC<>XMR atomic swaps (COMIT xmr-btc-swap / eigenwallet).

How swaps are identified
------------------------
COMIT's xmr-btc-swap protocol (continued today as UnstoppableSwap / eigenwallet) locks Bitcoin in a
P2WSH output built from the miniscript ``c:and_v(v:pk(A),pk_k(B))``. Its witness script is therefore
always exactly 70 bytes::

    0x21 <33-byte pubkey A> OP_CHECKSIGVERIFY(0xad) 0x21 <33-byte pubkey B> OP_CHECKSIG(0xac)

Lightning channels and ordinary 2-of-2 multisig use ``OP_2 <A> <B> OP_2 OP_CHECKMULTISIG`` instead,
so the pattern is distinctive. A P2WSH output only reveals its script when it is *spent*, so every
step of a swap that spends a shared output (redeem, cancel, refund, punish, ...) is detected, and the
lock transaction is identified retroactively as the parent of the first spend.

Swap step classification (follows swap-core/src/bitcoin/*.rs):

    lock ──► redeem          (nSequence = MAX, pays out)             swap completed
         ├─► early_refund    (indistinguishable from redeem on-chain; reported as redeem)
         └─► cancel          (nSequence = cancel timelock, pays to shared P2WSH)
                 ├─► refund          (nSequence = MAX)
                 ├─► punish          (nSequence = punish timelock)
                 └─► partial_refund  (2 outputs: refund + shared "amnesty" P2WSH)
                         ├─► reclaim   (nSequence = remaining refund timelock)
                         └─► withhold  (nSequence = MAX, pays to shared "burn" P2WSH)
                                 └─► mercy

Design: ``Chain`` (any Esplora-compatible explorer, so Bitcoin forks such as Litecoin work by
swapping the base URL), ``PriceFeed`` (exchange ticker) and ``Notifier`` (X API v2, Apprise for
~100 other platforms, or stdout) are independent, pluggable classes.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Iterable

SEQ_MAX = 0xFFFFFFFF
UA = {"User-Agent": "swapwatch/1.0 (+https://github.com/mattsegura/xmr-swap-watch)"}


# ───────────────────────────── primitives ─────────────────────────────

def is_swap_witness_script(ws: bytes) -> bool:
    """True for the 70-byte xmr-btc-swap shared-output script <A> CHECKSIGVERIFY <B> CHECKSIG."""
    return len(ws) == 70 and ws[0] == 0x21 and ws[34] == 0xAD and ws[35] == 0x21 and ws[69] == 0xAC


def _varint(f: io.BytesIO) -> int:
    n = f.read(1)[0]
    if n < 0xFD:
        return n
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[n]
    return int.from_bytes(f.read(size), "little")


def _dsha(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


@dataclass
class TxIn:
    prev_txid: str
    prev_vout: int
    sequence: int
    witness: list[bytes] = field(default_factory=list)

    @property
    def spends_swap_output(self) -> bool:
        return len(self.witness) == 3 and is_swap_witness_script(self.witness[-1])


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes

    @property
    def is_p2wsh(self) -> bool:
        return len(self.script_pubkey) == 34 and self.script_pubkey[:2] == b"\x00\x20"


@dataclass
class Tx:
    txid: str
    inputs: list[TxIn]
    outputs: list[TxOut]

    @classmethod
    def parse(cls, f: io.BytesIO) -> "Tx":
        version = f.read(4)
        segwit = f.read(2) == b"\x00\x01"
        if not segwit:
            f.seek(-2, 1)
        body_start = f.tell()
        ins = []
        for _ in range(_varint(f)):
            prev = f.read(32)[::-1].hex()
            vout = struct.unpack("<I", f.read(4))[0]
            f.read(_varint(f))  # scriptSig
            seq = struct.unpack("<I", f.read(4))[0]
            ins.append(TxIn(prev, vout, seq))
        outs = []
        for _ in range(_varint(f)):
            value = struct.unpack("<Q", f.read(8))[0]
            outs.append(TxOut(value, f.read(_varint(f))))
        body_end = f.tell()
        if segwit:
            for i in ins:
                i.witness = [f.read(_varint(f)) for _ in range(_varint(f))]
        locktime = f.read(4)
        end = f.tell()
        f.seek(body_start)
        body = f.read(body_end - body_start)
        f.seek(end)
        return cls(_dsha(version + body + locktime)[::-1].hex(), ins, outs)

    @classmethod
    def from_hex(cls, h: str) -> "Tx":
        return cls.parse(io.BytesIO(bytes.fromhex(h)))

    def swap_inputs(self) -> list[TxIn]:
        return [i for i in self.inputs if i.spends_swap_output]


def parse_block(raw: bytes) -> Iterable[Tx]:
    f = io.BytesIO(raw)
    f.read(80)
    for _ in range(_varint(f)):
        yield Tx.parse(f)


# ───────────────────────────── chain / price ─────────────────────────────

class Chain:
    """Esplora-compatible explorer (mempool.space, blockstream.info, litecoinspace.org, self-hosted)."""

    def __init__(self, name: str, ticker: str, api: str, explorer: str):
        self.name, self.ticker, self.api, self.explorer = name, ticker, api.rstrip("/"), explorer.rstrip("/")
        self._tx_cache: dict[str, Tx] = {}

    def _get(self, path: str) -> bytes:
        last = None
        for attempt in range(5):
            try:
                req = urllib.request.Request(self.api + path, headers=UA)
                return urllib.request.urlopen(req, timeout=60).read()
            except Exception as e:  # noqa: BLE001
                last = e
                time.sleep(2 + attempt * 4)
        raise RuntimeError(f"{self.api}{path}: {last}")

    def tip_height(self) -> int:
        return int(self._get("/blocks/tip/height"))

    def block_hash(self, height: int) -> str:
        return self._get(f"/block-height/{height}").decode().strip()

    def block_txs(self, height: int) -> Iterable[Tx]:
        return parse_block(self._get(f"/block/{self.block_hash(height)}/raw"))

    def tx(self, txid: str) -> Tx:
        if txid not in self._tx_cache:
            self._tx_cache[txid] = Tx.from_hex(self._get(f"/tx/{txid}/hex").decode().strip())
            if len(self._tx_cache) > 5000:
                self._tx_cache.pop(next(iter(self._tx_cache)))
        return self._tx_cache[txid]

    def tx_url(self, txid: str) -> str:
        return f"{self.explorer}/tx/{txid}"


BITCOIN = Chain("Bitcoin", "BTC", "https://mempool.space/api", "https://mempool.space")
LITECOIN = Chain("Litecoin", "LTC", "https://litecoinspace.org/api", "https://litecoinspace.org")
CHAINS = {"bitcoin": BITCOIN, "litecoin": LITECOIN}


class PriceFeed:
    """XMR priced in the chain's coin, from Kraken's public ticker (no key needed)."""

    KRAKEN_PAIRS = {"BTC": "XMRXBT", "LTC": None}

    def __init__(self, coin: str):
        self.coin = coin

    def xmr_per_coin(self) -> tuple[float, str]:
        pair = self.KRAKEN_PAIRS.get(self.coin)
        if pair:
            r = json.load(urllib.request.urlopen(urllib.request.Request(
                f"https://api.kraken.com/0/public/Ticker?pair={pair}", headers=UA), timeout=30))
            price = float(next(iter(r["result"].values()))["c"][0])  # last trade, coin per XMR
            return 1 / price, f"Kraken {pair} {price:.6f}"
        # fallback: cross via USD on Kraken
        def usd(p):
            r = json.load(urllib.request.urlopen(f"https://api.kraken.com/0/public/Ticker?pair={p}", timeout=30))
            return float(next(iter(r["result"].values()))["c"][0])
        xmr, coin = usd("XMRUSD"), usd(f"{self.coin}USD")
        return coin / xmr, f"Kraken XMRUSD/{self.coin}USD"


# ───────────────────────────── classification ─────────────────────────────

@dataclass
class SwapEvent:
    step: str
    txid: str
    lock_txid: str
    amount_sats: int  # value locked in the swap (BTC side of the trade)
    height: int | None = None

    @property
    def completed(self) -> bool:
        return self.step == "redeem"


class SwapClassifier:
    def __init__(self, chain: Chain):
        self.chain = chain
        self._roles: dict[str, tuple[str, str, int]] = {}  # txid -> (step, lock_txid, lock_amount)

    def classify(self, tx: Tx, depth: int = 0) -> tuple[str, str, int] | None:
        if tx.txid in self._roles:
            return self._roles[tx.txid]
        ins = tx.swap_inputs()
        if not ins or depth > 6:
            return None
        i = ins[0]
        parent = self.chain.tx(i.prev_txid)
        parent_role = self.classify(parent, depth + 1)
        out_p2wsh = [o for o in tx.outputs if o.is_p2wsh]
        if parent_role is None:  # parent is the lock transaction
            lock_txid, lock_amount = parent.txid, parent.outputs[i.prev_vout].value
            if i.sequence != SEQ_MAX and len(tx.outputs) == 1 and out_p2wsh:
                step = "cancel"
            else:
                step = "redeem"
        else:
            pstep, lock_txid, lock_amount = parent_role
            if pstep == "cancel":
                if len(tx.outputs) >= 2 and out_p2wsh:
                    step = "partial_refund"
                elif i.sequence == SEQ_MAX:
                    step = "refund"
                else:
                    step = "punish"
            elif pstep == "partial_refund":
                step = "withhold" if (i.sequence == SEQ_MAX and out_p2wsh) else "reclaim"
            elif pstep == "withhold":
                step = "mercy"
            else:
                step = "unknown"
        role = (step, lock_txid, lock_amount)
        self._roles[tx.txid] = role
        if len(self._roles) > 20000:
            self._roles.pop(next(iter(self._roles)))
        return role

    def events(self, txs: Iterable[Tx], height: int | None = None) -> list[SwapEvent]:
        out = []
        for tx in txs:
            if not tx.swap_inputs():
                continue
            self.chain._tx_cache.setdefault(tx.txid, tx)
            role = self.classify(tx)
            if role:
                out.append(SwapEvent(role[0], tx.txid, role[1], role[2], height))
        return out


# ───────────────────────────── notifiers ─────────────────────────────

STEP_TEXT = {
    "redeem": "✅ BTC→XMR atomic swap completed",
    "cancel": "⏳ Atomic swap cancelled (timelock expired)",
    "refund": "↩️ Atomic swap refunded",
    "partial_refund": "↩️ Atomic swap partially refunded",
    "punish": "⚠️ Atomic swap punished",
    "reclaim": "↩️ Atomic swap anti-spam deposit reclaimed",
    "withhold": "⚠️ Atomic swap deposit withheld",
    "mercy": "↩️ Atomic swap deposit released",
}


def format_post(ev: SwapEvent, chain: Chain, xmr_per_coin: float, rate_src: str) -> str:
    coin = ev.amount_sats / 1e8
    xmr = coin * xmr_per_coin
    return (f"{STEP_TEXT.get(ev.step, ev.step)}\n"
            f"{coin:.8f} {chain.ticker} ⇄ ~{xmr:.4f} XMR\n"
            f"({rate_src})\n"
            f"{chain.ticker} txid: {ev.txid}\n"
            f"#Monero $XMR #{chain.name}")


class Notifier:
    def send(self, text: str) -> str:  # returns a reference (URL/id)
        raise NotImplementedError


class StdoutNotifier(Notifier):
    def send(self, text: str) -> str:
        print("-----\n" + text + "\n-----", flush=True)
        return "stdout"


class XNotifier(Notifier):
    """Posts via X API v2 (POST /2/tweets) with OAuth 1.0a user context. Stdlib only."""

    URL = "https://api.x.com/2/tweets"

    def __init__(self, consumer_key, consumer_secret, access_token, access_secret):
        self.ck, self.cs, self.at, self.ats = consumer_key, consumer_secret, access_token, access_secret

    @classmethod
    def from_env(cls) -> "XNotifier | None":
        keys = [os.environ.get(k) for k in ("X_API_KEY", "X_API_SECRET", "X_ACCESS_TOKEN", "X_ACCESS_SECRET")]
        return cls(*keys) if all(keys) else None

    def _auth_header(self, method: str, url: str) -> str:
        q = lambda s: urllib.parse.quote(str(s), safe="~")  # noqa: E731
        params = {
            "oauth_consumer_key": self.ck, "oauth_nonce": secrets.token_hex(16),
            "oauth_signature_method": "HMAC-SHA1", "oauth_timestamp": str(int(time.time())),
            "oauth_token": self.at, "oauth_version": "1.0",
        }
        base = "&".join([method, q(url), q("&".join(f"{q(k)}={q(v)}" for k, v in sorted(params.items())))])
        key = f"{q(self.cs)}&{q(self.ats)}".encode()
        params["oauth_signature"] = base64.b64encode(hmac.new(key, base.encode(), hashlib.sha1).digest()).decode()
        return "OAuth " + ", ".join(f'{q(k)}="{q(v)}"' for k, v in sorted(params.items()))

    def send(self, text: str) -> str:
        req = urllib.request.Request(self.URL, data=json.dumps({"text": text}).encode(), method="POST",
                                     headers={"Authorization": self._auth_header("POST", self.URL),
                                              "Content-Type": "application/json", **UA})
        try:
            r = json.load(urllib.request.urlopen(req, timeout=30))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"X API {e.code}: {e.read().decode()[:400]}") from e
        return f"https://x.com/i/web/status/{r['data']['id']}"


class XOAuth2Notifier(Notifier):
    """Posts via X API v2 with an OAuth 2.0 user token (PKCE). X apps created after 2026-12-01 cannot use
    OAuth 1.0a. The refresh token rotates on every use, so it is persisted in ``token_file``.
    Bootstrap the token file once with ``python3 xauth.py``."""

    TOKEN_URL = "https://api.x.com/2/oauth2/token"

    def __init__(self, client_id: str, client_secret: str | None, token_file: str):
        self.client_id, self.client_secret, self.token_file = client_id, client_secret, token_file
        with open(token_file) as f:
            self.tok = json.load(f)

    @classmethod
    def from_env(cls) -> "XOAuth2Notifier | None":
        cid, tf = os.environ.get("X_CLIENT_ID"), os.environ.get("X_TOKEN_FILE")
        if cid and tf and os.path.exists(tf):
            return cls(cid, os.environ.get("X_CLIENT_SECRET") or None, tf)
        return None

    @staticmethod
    def token_request(client_id, client_secret, form: dict) -> dict:
        headers = {"Content-Type": "application/x-www-form-urlencoded", **UA}
        form = {**form, "client_id": client_id}
        if client_secret:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        req = urllib.request.Request(XOAuth2Notifier.TOKEN_URL, data=urllib.parse.urlencode(form).encode(),
                                     headers=headers, method="POST")
        try:
            tok = json.load(urllib.request.urlopen(req, timeout=30))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"X token {e.code}: {e.read().decode()[:300]}") from e
        tok["expires_at"] = time.time() + int(tok.get("expires_in", 7200)) - 120
        return tok

    def _save(self):
        tmp = self.token_file + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(self.tok, f)
        os.replace(tmp, self.token_file)

    def _access_token(self) -> str:
        if time.time() >= self.tok.get("expires_at", 0):
            new = self.token_request(self.client_id, self.client_secret,
                                     {"grant_type": "refresh_token", "refresh_token": self.tok["refresh_token"]})
            new.setdefault("refresh_token", self.tok["refresh_token"])
            self.tok = new
            self._save()
        return self.tok["access_token"]

    def send(self, text: str) -> str:
        req = urllib.request.Request(XNotifier.URL, data=json.dumps({"text": text}).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + self._access_token(),
                                              "Content-Type": "application/json", **UA})
        try:
            r = json.load(urllib.request.urlopen(req, timeout=30))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"X API {e.code}: {e.read().decode()[:400]}") from e
        return f"https://x.com/i/web/status/{r['data']['id']}"


class AppriseNotifier(Notifier):
    """Any Apprise URL(s): Telegram, Discord, Mastodon, Nostr, Matrix, ... (pip install apprise)."""

    def __init__(self, urls: list[str]):
        import apprise  # optional dependency
        self.ap = apprise.Apprise()
        for u in urls:
            self.ap.add(u)

    def send(self, text: str) -> str:
        if not self.ap.notify(body=text):
            raise RuntimeError("apprise delivery failed")
        return "apprise"


# ───────────────────────────── runner ─────────────────────────────

class State:
    def __init__(self, path: str):
        self.path = path
        self.data = {"height": None, "posted": []}
        if os.path.exists(path):
            with open(path) as f:
                self.data = json.load(f)

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=1)
        os.replace(tmp, self.path)

    def posted(self, txid: str) -> bool:
        return txid in self.data["posted"]

    def mark(self, txid: str):
        self.data["posted"] = (self.data["posted"] + [txid])[-5000:]


def build_notifiers(args) -> list[Notifier]:
    ns: list[Notifier] = [StdoutNotifier()]
    if not args.dry_run:
        x = XOAuth2Notifier.from_env() or XNotifier.from_env()
        if x:
            ns.append(x)
        urls = [u for u in os.environ.get("APPRISE_URLS", "").split() if u]
        if urls:
            ns.append(AppriseNotifier(urls))
    return ns


def announce(ev: SwapEvent, chain: Chain, feed: PriceFeed, notifiers, state: State, steps: set[str]):
    if ev.step not in steps or state.posted(ev.txid):
        return
    rate, src = feed.xmr_per_coin()
    text = format_post(ev, chain, rate, src)
    for n in notifiers:
        try:
            ref = n.send(text)
            if not isinstance(n, StdoutNotifier):
                print(f"posted via {type(n).__name__}: {ref}", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"notify error {type(n).__name__}: {e}", file=sys.stderr, flush=True)
    state.mark(ev.txid)
    state.save()


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--chain", default="bitcoin", choices=sorted(CHAINS))
    p.add_argument("--api", help="override Esplora API base URL")
    p.add_argument("--state", default="swapwatch-state.json")
    p.add_argument("--steps", default="redeem", help="comma list of steps to announce, or 'all'")
    p.add_argument("--backfill", type=int, default=0, help="also scan N blocks below the tip on first start")
    p.add_argument("--scan", type=int, help="one-shot: scan the last N blocks, print events and exit")
    p.add_argument("--tx", help="one-shot: classify a single txid and exit")
    p.add_argument("--max-posts", type=int, default=0, help="stop after posting this many (0 = unlimited)")
    p.add_argument("--interval", type=int, default=60)
    p.add_argument("--dry-run", action="store_true", help="print posts instead of sending them")
    args = p.parse_args(argv)

    chain = CHAINS[args.chain]
    if args.api:
        chain.api = args.api.rstrip("/")
    clf = SwapClassifier(chain)
    feed = PriceFeed(chain.ticker)
    steps = set(STEP_TEXT) if args.steps == "all" else set(args.steps.split(","))

    if args.tx:
        tx = chain.tx(args.tx)
        print(json.dumps([e.__dict__ for e in clf.events([tx])], indent=1))
        return
    if args.scan:
        tip = chain.tip_height()
        for h in range(tip - args.scan + 1, tip + 1):
            for e in clf.events(chain.block_txs(h), h):
                print(json.dumps(e.__dict__), flush=True)
        return

    state = State(args.state)
    notifiers = build_notifiers(args)
    print(f"swapwatch on {chain.name}; notifiers={[type(n).__name__ for n in notifiers]} steps={sorted(steps)}",
          flush=True)
    sent = 0
    while True:
        try:
            tip = chain.tip_height()
            start = state.data["height"]
            start = (tip - args.backfill) if start is None else start + 1
            for h in range(start, tip + 1):
                for ev in clf.events(chain.block_txs(h), h):
                    before = len(state.data["posted"])
                    announce(ev, chain, feed, notifiers, state, steps)
                    sent += len(state.data["posted"]) > before
                    if args.max_posts and sent >= args.max_posts:
                        state.data["height"] = h
                        state.save()
                        return
                state.data["height"] = h
                state.save()
        except Exception as e:  # noqa: BLE001
            print(f"loop error: {e}", file=sys.stderr, flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
