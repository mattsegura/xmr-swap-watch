# xmr-swap-watch

A bot that detects BTC⇄XMR atomic swaps on the Bitcoin blockchain and posts them to X (and any
[Apprise](https://github.com/caronc/apprise) target). Live at [@xmrswapwatch](https://x.com/xmrswapwatch). Built for
[Monero bounty #3: "Twitter bot for COMIT BTC atomic swaps"](https://bounties.monero.social/posts/3/6-120m-twitter-bot-for-comit-btc-atomic-swaps).

Single file, Python ≥ 3.9 standard library only (Apprise optional).

## How a COMIT swap is identified on-chain

COMIT's [xmr-btc-swap](https://github.com/comit-network/xmr-btc-swap) protocol, continued as
UnstoppableSwap / [eigenwallet](https://github.com/eigenwallet/core), locks BTC in a P2WSH output built from the
miniscript `c:and_v(v:pk(A),pk_k(B))`
([`swap-core/src/bitcoin.rs`](https://github.com/eigenwallet/core/blob/main/swap-core/src/bitcoin.rs)).
When that output is spent, the witness reveals a script that is **always exactly 70 bytes**:

```
21 <pubkey A, 33 bytes>  ad (OP_CHECKSIGVERIFY)  21 <pubkey B, 33 bytes>  ac (OP_CHECKSIG)
```

Lightning channels and ordinary 2-of-2 multisig use `OP_2 <A> <B> OP_2 OP_CHECKMULTISIG`, so this pattern is
specific to the swap protocol. Every step that spends a shared output is detected, and its ancestry is followed
back to the lock transaction to classify it and recover the swapped amount:

| step | how it is recognised |
|---|---|
| **redeem** (swap completed) | spends the lock output, `nSequence = 0xffffffff` |
| cancel | spends the lock output with a relative timelock, pays to a new shared P2WSH |
| refund / punish | spends the cancel output (`nSequence` max / punish timelock) |
| partial_refund | spends the cancel output, pays refund + shared "amnesty" deposit |
| reclaim / withhold / mercy | later steps of the anti-spam deposit |

Example, the full eigenwallet cancel path in blocks 980508–980511:
`25ddd787…` (lock) → `b0a74052…` (cancel, nSequence 30) → `a7cbcfd5…` (partial refund) → `7819f0d4…` (reclaim).

The XMR amount is computed from the live Kraken `XMRXBT` last trade.

## Optional bounty criteria

* **Object-oriented and fork-adaptable:** `Chain` is any Esplora-compatible explorer (`--chain litecoin` ships;
  `--api` points it at any other fork or a self-hosted node). `PriceFeed` and `Notifier` are pluggable.
* **Tracks the swap steps:** lock (retroactively), redeem, cancel, refund, punish, partial refund, reclaim,
  withhold, mercy. Use `--steps all` to announce all of them.
* **Multi-platform:** set `APPRISE_URLS` (space-separated) to also post to Telegram, Discord, Mastodon, Nostr,
  Matrix and more.

## Usage

```bash
python3 swapwatch.py --scan 12                        # one-shot: list swap events in the last 12 blocks
python3 swapwatch.py --tx <txid>                      # classify one transaction
python3 swapwatch.py --dry-run --backfill 6           # run the bot, print posts instead of sending

# X (apps created after 2026-12-01 must use OAuth 2.0): one-time PKCE bootstrap as the bot account
export X_CLIENT_ID=… X_CLIENT_SECRET=…
python3 xauth.py url https://your/callback          # open while logged in as the bot, click Authorize
python3 xauth.py exchange https://your/callback '<redirected url>' ~/.config/swapwatch/x-token.json
export X_TOKEN_FILE=~/.config/swapwatch/x-token.json  # refresh token rotates and is persisted here
python3 swapwatch.py --backfill 3 --state state.json
# legacy OAuth 1.0a apps: X_API_KEY / X_API_SECRET / X_ACCESS_TOKEN / X_ACCESS_SECRET
python3 -m unittest discover -s tests                 # offline tests on real mainnet fixtures
```

Posts contain only the step, amounts, exchange rate and the Bitcoin txid. They include no addresses and no links,
because X charges $0.015 per plain post but $0.20 per post with a URL.

A systemd unit is in `deploy/swapwatch.service`.

## Limits

* `redeem` and the rare `early_refund` look the same on-chain; both are reported as redeem.
* If eigenwallet moves to Taproot key-path spends ([eigenwallet/core#660](https://github.com/eigenwallet/core/issues/660)),
  the script is no longer revealed and this fingerprint stops working.

MIT licensed.
