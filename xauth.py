#!/usr/bin/env python3
"""One-time X OAuth 2.0 (PKCE) bootstrap for swapwatch.

  X_CLIENT_ID=... [X_CLIENT_SECRET=...] python3 xauth.py url  REDIRECT_URI     # prints the authorize URL
  (open it while logged in as the bot account, click Authorize, copy the URL you are redirected to)
  X_CLIENT_ID=... [X_CLIENT_SECRET=...] python3 xauth.py exchange REDIRECT_URI 'https://...?state=..&code=..' TOKEN_FILE
"""
import base64
import hashlib
import json
import os
import secrets
import sys
import urllib.parse

from swapwatch import XOAuth2Notifier

PENDING = os.path.expanduser("~/.config/swapwatch/xauth-pending.json")
SCOPES = "tweet.read tweet.write users.read offline.access"


def main():
    cid, csec = os.environ["X_CLIENT_ID"], os.environ.get("X_CLIENT_SECRET") or None
    cmd, redirect = sys.argv[1], sys.argv[2]
    if cmd == "url":
        verifier = secrets.token_urlsafe(64)[:96]
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state = secrets.token_urlsafe(16)
        os.makedirs(os.path.dirname(PENDING), exist_ok=True)
        with open(os.open(PENDING, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump({"verifier": verifier, "state": state}, f)
        print("https://x.com/i/oauth2/authorize?" + urllib.parse.urlencode({
            "response_type": "code", "client_id": cid, "redirect_uri": redirect, "scope": SCOPES,
            "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}))
    elif cmd == "exchange":
        pend = json.load(open(PENDING))
        q = urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[3]).query)
        if q.get("state", [""])[0] != pend["state"]:
            sys.exit("state mismatch")
        tok = XOAuth2Notifier.token_request(cid, csec, {
            "grant_type": "authorization_code", "code": q["code"][0], "redirect_uri": redirect,
            "code_verifier": pend["verifier"]})
        out = sys.argv[4]
        with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(tok, f)
        os.remove(PENDING)
        print("saved token to", out, "scopes:", tok.get("scope"))


if __name__ == "__main__":
    main()
