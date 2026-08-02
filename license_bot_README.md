# License Key System Bot

Discord bot for generating and managing license keys for your own software,
plus an HTTP API your actual application calls to validate a key at runtime.
Includes HWID (machine) locking and expiry.

## Commands

| Command | Who | What |
|---|---|---|
| `/generatekey product duration_days max_activations amount note` | Admin | Creates key(s) |
| `/redeem key` | Anyone | Ties a key to their Discord account, starts expiry |
| `/mylicenses` | Anyone | View your own redeemed licenses |
| `/keyinfo key` | Admin | Full details on a key |
| `/revoke key` | Admin | Kills a key immediately |
| `/resethwid key` | Admin | Clears a key's bound machines (customer got a new PC, etc) |
| `/extend key days` | Admin | Pushes back a key's expiry |
| `/licensestats` | Admin | Totals: generated / redeemed / revoked |
| `/panel` | Admin | Posts a persistent button panel (see below) |

## The self-service panel

`/panel` posts a permanent embed with 5 buttons, so customers can handle
everything themselves without needing a command:

- **🔑 Redeem Key** -- opens a popup to type in a key, redeems it
- **♻️ Reset HWID** -- clears their own key's machine lock (rate-limited by
  `HWID_RESET_COOLDOWN_HOURS`, default 24h, so it can't be used to casually
  share one key across machines)
- **🎭 Get Role** -- re-applies the license role if it's missing, as long as
  they have an active license
- **📊 Stats** -- shows total/redeemed/revoked counts
- **📥 Get Script** -- delivers the tool (file or link, see `SCRIPT_FILE_PATH`
  / `SCRIPT_URL` in `.env`) -- only works if they have an active license

If a user owns more than one key, Reset HWID / Get Role show a dropdown so
they pick which license the action applies to.

The panel survives bot restarts (it's a persistent view, re-registered on
startup) -- you only need to run `/panel` once per channel.

## The validation API (this is what your software actually calls)

```
POST /api/validate
Headers: X-API-Key: <your API_SECRET>
Body:    {"key": "LIC-AB12F-CD34G-EF56H", "hwid": "<machine fingerprint>"}
```

Response:
```json
{"valid": true, "product": "MyTool", "expires_at": "2026-09-01T12:00:00+00:00"}
```
or
```json
{"valid": false, "reason": "activation_limit_reached", "detail": "Contact support to reset this key's HWID"}
```

Possible `reason` values when `valid` is false: `unknown_key`, `revoked`,
`not_redeemed`, `expired`, `activation_limit_reached`, `unauthorized`
(bad/missing API key), `missing_key_or_hwid`.

**Getting a HWID in your own app:** any stable machine fingerprint works --
e.g. a hash of the disk serial number, MAC address, or (Windows)
`wmic csproduct get uuid`. Keep it consistent between runs; that's the only
requirement.

### Example client call (Python)

```python
import requests

resp = requests.post(
    "https://your-app.up.railway.app/api/validate",
    headers={"X-API-Key": "your-api-secret"},
    json={"key": user_entered_key, "hwid": get_machine_id()},
    timeout=10,
)
data = resp.json()
if not data["valid"]:
    print("License check failed:", data["reason"])
    exit(1)
```

## Setup

1. Create the Discord bot as usual (Developer Portal, enable Server Members
   Intent, invite it with `applications.commands` + basic role/message perms).
2. `pip install -r requirements.txt`
3. Copy `.env.example` to `.env`, fill in `DISCORD_TOKEN` and a long random
   `API_SECRET` (this is what protects your validate endpoint -- treat it
   like a password).
4. `python license_bot.py`
5. **If deploying somewhere like Railway**: the validation API needs to be
   reachable from the internet by your actual software, so enable public
   networking / generate a domain for the service. Railway sets `$PORT`
   automatically, which the bot already reads.

## Security notes

- `API_SECRET` is the only thing standing between the public internet and
  your `/api/validate` endpoint -- don't skip setting it, don't commit it,
  and rotate it if it ever leaks.
- HWID locking prevents casual key sharing (one key -> N specific machines,
  configurable via `max_activations`) but isn't unbeatable against a
  determined attacker spoofing hardware IDs -- treat it as a speed bump for
  casual sharing, not a hard DRM guarantee.
- Keys are generated with Python's `secrets` module (cryptographically
  random), not a predictable counter/sequence.
