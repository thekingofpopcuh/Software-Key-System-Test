"""
License Key System Bot -- single file.

A Discord bot for generating/managing license keys for your own software,
PLUS a small HTTP API that your actual application calls at runtime to
check whether a key is valid (this is the part that makes it a real
license system, not just a Discord role).

HOW IT FITS TOGETHER
  1. You (admin) run /generatekey in Discord -> get a key like LIC-AB12F-...
  2. You give that key to a customer (however you sell/distribute it)
  3. Customer runs /redeem <key> in your Discord -> it's now tied to
     their Discord account and starts its expiry countdown
  4. Your actual software, when it starts, calls:
         POST https://your-app.up.railway.app/api/validate
         headers: X-API-Key: <API_SECRET>
         body:    {"key": "LIC-...", "hwid": "<machine fingerprint>"}
     and gets back {"valid": true/false, "reason": "...", ...}
  5. First successful validation locks the key to that HWID (up to
     max_activations machines); further checks from a different machine
     are rejected until an admin runs /resethwid

SETUP
  1. pip install -r requirements.txt
  2. Set env vars (see .env.example): DISCORD_TOKEN, API_SECRET,
     LICENSE_ROLE_ID (optional), ADMIN_ROLE_ID (optional)
  3. python license_bot.py
  4. On Railway: enable public networking / generate a domain for this
     service so your software can actually reach the /api/validate
     endpoint over the internet. Railway sets $PORT automatically.
"""

import os
import secrets
import logging
import asyncio
import sqlite3
from datetime import datetime, timedelta, timezone

import discord
from discord import app_commands
from discord.ext import commands
from dotenv import load_dotenv
from aiohttp import web

load_dotenv()

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s: %(message)s")
log = logging.getLogger("license-bot")


def _clean(raw: str) -> str:
    t = raw.strip()
    if len(t) >= 2 and t[0] == t[-1] and t[0] in ("'", '"'):
        t = t[1:-1].strip()
    return t


DISCORD_TOKEN = _clean(os.getenv("DISCORD_TOKEN", ""))
API_SECRET = _clean(os.getenv("API_SECRET", ""))
LICENSE_ROLE_ID = int(os.getenv("LICENSE_ROLE_ID") or 0)
ADMIN_ROLE_ID = int(os.getenv("ADMIN_ROLE_ID") or 0)
DB_PATH = os.getenv("DB_PATH", "licenses.db")
PORT = int(os.getenv("PORT") or 8080)

# Panel / self-service config
SCRIPT_URL = os.getenv("SCRIPT_URL", "").strip()
SCRIPT_FILE_PATH = os.getenv("SCRIPT_FILE_PATH", "").strip()
HWID_RESET_COOLDOWN_HOURS = int(os.getenv("HWID_RESET_COOLDOWN_HOURS") or 24)

# ============================== DATABASE ================================

def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _init_db_sync():
    conn = _db()
    conn.execute(
        """CREATE TABLE IF NOT EXISTS licenses (
            key TEXT PRIMARY KEY,
            product TEXT NOT NULL,
            duration_days INTEGER NOT NULL DEFAULT 30,
            max_activations INTEGER NOT NULL DEFAULT 1,
            bound_hwids TEXT NOT NULL DEFAULT '',
            discord_id INTEGER,
            created_at TEXT NOT NULL,
            redeemed_at TEXT,
            expires_at TEXT,
            revoked INTEGER NOT NULL DEFAULT 0,
            note TEXT DEFAULT '',
            last_hwid_reset_at TEXT
        )"""
    )
    # safe migration for DBs created before this column existed
    try:
        conn.execute("ALTER TABLE licenses ADD COLUMN last_hwid_reset_at TEXT")
    except sqlite3.OperationalError:
        pass  # column already exists
    conn.commit()
    conn.close()


async def init_db():
    await asyncio.to_thread(_init_db_sync)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(s: str) -> datetime:
    return datetime.fromisoformat(s)


ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O/1/I/L confusion


def generate_key_string(product: str) -> str:
    prefix = "".join(ch for ch in product.upper() if ch.isalnum())[:4] or "LIC"
    groups = ["".join(secrets.choice(ALPHABET) for _ in range(5)) for _ in range(3)]
    return f"{prefix}-" + "-".join(groups)


def _create_keys_sync(product: str, duration_days: int, max_activations: int, amount: int, note: str) -> list:
    conn = _db()
    keys = []
    for _ in range(amount):
        key = generate_key_string(product)
        while conn.execute("SELECT 1 FROM licenses WHERE key = ?", (key,)).fetchone():
            key = generate_key_string(product)  # extremely unlikely collision, re-roll just in case
        conn.execute(
            "INSERT INTO licenses (key, product, duration_days, max_activations, created_at, note) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (key, product, duration_days, max_activations, _now_iso(), note),
        )
        keys.append(key)
    conn.commit()
    conn.close()
    return keys


def _get_license_sync(key: str):
    conn = _db()
    row = conn.execute("SELECT * FROM licenses WHERE key = ?", (key,)).fetchone()
    conn.close()
    return dict(row) if row else None


def _get_licenses_for_user_sync(discord_id: int) -> list:
    conn = _db()
    rows = conn.execute("SELECT * FROM licenses WHERE discord_id = ?", (discord_id,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _redeem_sync(key: str, discord_id: int):
    conn = _db()
    row = conn.execute("SELECT * FROM licenses WHERE key = ?", (key,)).fetchone()
    if row is None:
        conn.close()
        return None, "not_found"
    row = dict(row)
    if row["revoked"]:
        conn.close()
        return row, "revoked"
    if row["redeemed_at"]:
        conn.close()
        return row, "already_redeemed_by_you" if row["discord_id"] == discord_id else "already_redeemed_by_other"

    redeemed_at = _now_iso()
    expires_at = None
    if row["duration_days"] and row["duration_days"] > 0:
        expires_at = (datetime.now(timezone.utc) + timedelta(days=row["duration_days"])).isoformat()

    conn.execute(
        "UPDATE licenses SET discord_id = ?, redeemed_at = ?, expires_at = ? WHERE key = ?",
        (discord_id, redeemed_at, expires_at, key),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM licenses WHERE key = ?", (key,)).fetchone()
    conn.close()
    return dict(row), "ok"


def _revoke_sync(key: str):
    conn = _db()
    conn.execute("UPDATE licenses SET revoked = 1 WHERE key = ?", (key,))
    changed = conn.total_changes
    conn.commit()
    conn.close()
    return changed > 0


def _reset_hwid_sync(key: str):
    conn = _db()
    conn.execute("UPDATE licenses SET bound_hwids = '' WHERE key = ?", (key,))
    changed = conn.total_changes
    conn.commit()
    conn.close()
    return changed > 0


def _extend_sync(key: str, days: int):
    conn = _db()
    row = conn.execute("SELECT * FROM licenses WHERE key = ?", (key,)).fetchone()
    if row is None:
        conn.close()
        return None
    row = dict(row)
    if row["expires_at"] is None:
        conn.close()
        return "lifetime"  # nothing to extend
    new_expiry = _parse_iso(row["expires_at"]) + timedelta(days=days)
    conn.execute("UPDATE licenses SET expires_at = ? WHERE key = ?", (new_expiry.isoformat(), key))
    conn.commit()
    conn.close()
    return new_expiry


def _is_active(row: dict) -> bool:
    if row["revoked"] or not row["redeemed_at"]:
        return False
    if row["expires_at"] and datetime.now(timezone.utc) > _parse_iso(row["expires_at"]):
        return False
    return True


def _get_active_licenses_for_user_sync(discord_id: int) -> list:
    conn = _db()
    rows = conn.execute(
        "SELECT * FROM licenses WHERE discord_id = ? AND revoked = 0 AND redeemed_at IS NOT NULL",
        (discord_id,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows if _is_active(dict(r))]


def _self_reset_hwid_sync(key: str, discord_id: int):
    """Self-service HWID reset, gated by ownership + a cooldown.
    Returns one of: 'ok', 'not_found', 'not_owner', 'cooldown:<hours_left>'"""
    conn = _db()
    row = conn.execute("SELECT * FROM licenses WHERE key = ?", (key,)).fetchone()
    if row is None:
        conn.close()
        return "not_found"
    row = dict(row)
    if row["discord_id"] != discord_id:
        conn.close()
        return "not_owner"
    if row["last_hwid_reset_at"]:
        elapsed = datetime.now(timezone.utc) - _parse_iso(row["last_hwid_reset_at"])
        remaining = timedelta(hours=HWID_RESET_COOLDOWN_HOURS) - elapsed
        if remaining.total_seconds() > 0:
            hours_left = remaining.total_seconds() / 3600
            conn.close()
            return f"cooldown:{hours_left:.1f}"
    conn.execute(
        "UPDATE licenses SET bound_hwids = '', last_hwid_reset_at = ? WHERE key = ?",
        (_now_iso(), key),
    )
    conn.commit()
    conn.close()
    return "ok"


def _stats_sync():
    conn = _db()
    total = conn.execute("SELECT COUNT(*) c FROM licenses").fetchone()["c"]
    redeemed = conn.execute("SELECT COUNT(*) c FROM licenses WHERE redeemed_at IS NOT NULL").fetchone()["c"]
    revoked = conn.execute("SELECT COUNT(*) c FROM licenses WHERE revoked = 1").fetchone()["c"]
    conn.close()
    return {"total": total, "redeemed": redeemed, "unredeemed": total - redeemed, "revoked": revoked}


def _validate_sync(key: str, hwid: str):
    conn = _db()
    row = conn.execute("SELECT * FROM licenses WHERE key = ?", (key,)).fetchone()
    if row is None:
        conn.close()
        return {"valid": False, "reason": "unknown_key"}
    row = dict(row)

    if row["revoked"]:
        conn.close()
        return {"valid": False, "reason": "revoked"}

    if not row["redeemed_at"]:
        conn.close()
        return {"valid": False, "reason": "not_redeemed", "detail": "Run /redeem in Discord first"}

    if row["expires_at"]:
        if datetime.now(timezone.utc) > _parse_iso(row["expires_at"]):
            conn.close()
            return {"valid": False, "reason": "expired", "expired_at": row["expires_at"]}

    bound = [h for h in row["bound_hwids"].split(",") if h]
    if hwid in bound:
        conn.close()
        return {"valid": True, "product": row["product"], "expires_at": row["expires_at"]}

    if len(bound) < row["max_activations"]:
        bound.append(hwid)
        conn.execute("UPDATE licenses SET bound_hwids = ? WHERE key = ?", (",".join(bound), key))
        conn.commit()
        conn.close()
        return {"valid": True, "product": row["product"], "expires_at": row["expires_at"], "newly_activated": True}

    conn.close()
    return {"valid": False, "reason": "activation_limit_reached", "detail": "Contact support to reset this key's HWID"}

# =============================== BOT =====================================

INTENTS = discord.Intents.default()
INTENTS.members = True

bot = commands.Bot(command_prefix="!lic ", intents=INTENTS, help_command=None)
_web_started = False


def is_admin(member: discord.Member) -> bool:
    if member.guild_permissions.administrator or member.id == member.guild.owner_id:
        return True
    if ADMIN_ROLE_ID:
        return any(r.id == ADMIN_ROLE_ID for r in member.roles)
    return False


def _require_admin():
    async def predicate(interaction: discord.Interaction) -> bool:
        if not isinstance(interaction.user, discord.Member) or not is_admin(interaction.user):
            await interaction.response.send_message("This command requires admin access.", ephemeral=True)
            return False
        return True
    return app_commands.check(predicate)


def _fmt_status(row: dict) -> str:
    if row["revoked"]:
        return "🔴 Revoked"
    if not row["redeemed_at"]:
        return "⚪ Unredeemed"
    if row["expires_at"] and datetime.now(timezone.utc) > _parse_iso(row["expires_at"]):
        return "🟠 Expired"
    return "🟢 Active"


def _license_embed(row: dict, title="License") -> discord.Embed:
    embed = discord.Embed(title=title, color=discord.Color.gold())
    embed.add_field(name="Key", value=f"`{row['key']}`", inline=False)
    embed.add_field(name="Product", value=row["product"], inline=True)
    embed.add_field(name="Status", value=_fmt_status(row), inline=True)
    embed.add_field(name="Activations", value=f"{len([h for h in row['bound_hwids'].split(',') if h])}/{row['max_activations']}", inline=True)
    embed.add_field(name="Owner", value=f"<@{row['discord_id']}>" if row["discord_id"] else "—", inline=True)
    embed.add_field(name="Redeemed", value=row["redeemed_at"] or "—", inline=True)
    embed.add_field(name="Expires", value=row["expires_at"] or ("never" if row["redeemed_at"] else "—"), inline=True)
    if row.get("note"):
        embed.add_field(name="Note", value=row["note"], inline=False)
    return embed


@bot.event
async def on_ready():
    global _web_started
    log.info(f"Logged in as {bot.user} ({bot.user.id})")
    await init_db()
    bot.add_view(PanelView())  # re-register persistent buttons after a restart
    try:
        synced = await bot.tree.sync()
        log.info(f"Synced {len(synced)} slash command(s)")
    except Exception as e:
        log.exception(f"Slash command sync failed: {e}")
    if not _web_started:
        _web_started = True
        asyncio.create_task(start_web_server())
    log.info("License bot online.")


# ---------- commands ----------

@bot.tree.command(name="generatekey", description="Generate one or more license keys (admin only)")
@app_commands.describe(
    product="Product/tool name these keys are for",
    duration_days="Days valid after redemption (0 = lifetime)",
    max_activations="How many machines (HWIDs) one key can be used on",
    amount="How many keys to generate",
    note="Optional internal note (e.g. buyer name/order id)",
)
@_require_admin()
async def generatekey_cmd(
    interaction: discord.Interaction,
    product: str,
    duration_days: int = 30,
    max_activations: int = 1,
    amount: int = 1,
    note: str = "",
):
    amount = max(1, min(amount, 25))
    keys = await asyncio.to_thread(_create_keys_sync, product, duration_days, max_activations, amount, note)
    body = "\n".join(f"`{k}`" for k in keys)
    duration_label = "lifetime" if duration_days == 0 else f"{duration_days} day(s) from redemption"
    embed = discord.Embed(
        title=f"🔑 Generated {len(keys)} key(s) for {product}",
        description=body,
        color=discord.Color.gold(),
    )
    embed.add_field(name="Duration", value=duration_label, inline=True)
    embed.add_field(name="Max activations", value=str(max_activations), inline=True)
    await interaction.response.send_message(embed=embed, ephemeral=True)


@bot.tree.command(name="redeem", description="Redeem a license key to your account")
@app_commands.describe(key="Your license key")
async def redeem_cmd(interaction: discord.Interaction, key: str):
    key = key.strip().upper()
    row, status = await asyncio.to_thread(_redeem_sync, key, interaction.user.id)

    if status == "not_found":
        await interaction.response.send_message("❌ That key doesn't exist.", ephemeral=True)
        return
    if status == "revoked":
        await interaction.response.send_message("❌ This key has been revoked.", ephemeral=True)
        return
    if status == "already_redeemed_by_other":
        await interaction.response.send_message("❌ This key has already been redeemed by someone else.", ephemeral=True)
        return
    if status == "already_redeemed_by_you":
        await interaction.response.send_message("You've already redeemed this key.", embed=_license_embed(row), ephemeral=True)
        return

    if LICENSE_ROLE_ID and isinstance(interaction.user, discord.Member):
        role = interaction.guild.get_role(LICENSE_ROLE_ID)
        if role:
            try:
                await interaction.user.add_roles(role, reason="License redeemed")
            except discord.Forbidden:
                pass

    await interaction.response.send_message("✅ License activated!", embed=_license_embed(row), ephemeral=True)


@bot.tree.command(name="mylicenses", description="View your redeemed licenses")
async def mylicenses_cmd(interaction: discord.Interaction):
    rows = await asyncio.to_thread(_get_licenses_for_user_sync, interaction.user.id)
    if not rows:
        await interaction.response.send_message("You don't have any licenses redeemed yet.", ephemeral=True)
        return
    embeds = [_license_embed(r, title=f"Your license -- {r['product']}") for r in rows[:10]]
    await interaction.response.send_message(embeds=embeds, ephemeral=True)


@bot.tree.command(name="keyinfo", description="Look up a license key's details (admin only)")
@_require_admin()
async def keyinfo_cmd(interaction: discord.Interaction, key: str):
    row = await asyncio.to_thread(_get_license_sync, key.strip().upper())
    if row is None:
        await interaction.response.send_message("No license found with that key.", ephemeral=True)
        return
    await interaction.response.send_message(embed=_license_embed(row), ephemeral=True)


@bot.tree.command(name="revoke", description="Revoke a license key (admin only)")
@_require_admin()
async def revoke_cmd(interaction: discord.Interaction, key: str):
    key = key.strip().upper()
    row = await asyncio.to_thread(_get_license_sync, key)
    ok = await asyncio.to_thread(_revoke_sync, key)
    if not ok:
        await interaction.response.send_message("No license found with that key.", ephemeral=True)
        return
    if row and row["discord_id"] and LICENSE_ROLE_ID:
        member = interaction.guild.get_member(row["discord_id"])
        role = interaction.guild.get_role(LICENSE_ROLE_ID)
        if member and role:
            try:
                await member.remove_roles(role, reason="License revoked")
            except discord.Forbidden:
                pass
    await interaction.response.send_message(f"🔴 `{key}` revoked.", ephemeral=True)


@bot.tree.command(name="resethwid", description="Clear a key's bound machines so it can be re-activated (admin only)")
@_require_admin()
async def resethwid_cmd(interaction: discord.Interaction, key: str):
    ok = await asyncio.to_thread(_reset_hwid_sync, key.strip().upper())
    if not ok:
        await interaction.response.send_message("No license found with that key.", ephemeral=True)
        return
    await interaction.response.send_message(f"♻️ HWID lock cleared for `{key.strip().upper()}`.", ephemeral=True)


@bot.tree.command(name="extend", description="Extend a license key's expiry (admin only)")
@app_commands.describe(days="Days to add")
@_require_admin()
async def extend_cmd(interaction: discord.Interaction, key: str, days: int):
    result = await asyncio.to_thread(_extend_sync, key.strip().upper(), days)
    if result is None:
        await interaction.response.send_message("No license found with that key.", ephemeral=True)
    elif result == "lifetime":
        await interaction.response.send_message("That key is lifetime -- nothing to extend.", ephemeral=True)
    else:
        await interaction.response.send_message(f"✅ New expiry: {result.isoformat()}", ephemeral=True)


@bot.tree.command(name="licensestats", description="View license stats (admin only)")
@_require_admin()
async def stats_cmd(interaction: discord.Interaction):
    stats = await asyncio.to_thread(_stats_sync)
    embed = discord.Embed(title="📊 License stats", color=discord.Color.gold())
    for k, v in stats.items():
        embed.add_field(name=k.capitalize(), value=str(v), inline=True)
    await interaction.response.send_message(embed=embed, ephemeral=True)


# ============================ SELF-SERVICE PANEL ==========================

async def _apply_license_role(member: discord.Member):
    if not LICENSE_ROLE_ID:
        return False
    role = member.guild.get_role(LICENSE_ROLE_ID)
    if not role:
        return False
    try:
        await member.add_roles(role, reason="License panel: role sync")
        return True
    except discord.Forbidden:
        return False


class RedeemModal(discord.ui.Modal, title="Redeem a license key"):
    key_input = discord.ui.TextInput(label="License key", placeholder="LIC-AB12F-CD34G-EF56H", max_length=64)

    async def on_submit(self, interaction: discord.Interaction):
        key = self.key_input.value.strip().upper()
        row, status = await asyncio.to_thread(_redeem_sync, key, interaction.user.id)

        if status == "not_found":
            await interaction.response.send_message("❌ That key doesn't exist.", ephemeral=True)
            return
        if status == "revoked":
            await interaction.response.send_message("❌ This key has been revoked.", ephemeral=True)
            return
        if status == "already_redeemed_by_other":
            await interaction.response.send_message("❌ This key has already been redeemed by someone else.", ephemeral=True)
            return
        if status == "already_redeemed_by_you":
            await interaction.response.send_message("You've already redeemed this key.", embed=_license_embed(row), ephemeral=True)
            return

        if isinstance(interaction.user, discord.Member):
            await _apply_license_role(interaction.user)
        await interaction.response.send_message("✅ License activated!", embed=_license_embed(row), ephemeral=True)


class KeyPickerSelect(discord.ui.Select):
    """Shown when a user has more than one license, so self-service actions
    know which specific key to act on."""

    def __init__(self, rows: list, action: str):
        self.rows = {r["key"]: r for r in rows}
        self.action = action
        options = [
            discord.SelectOption(label=r["key"], description=r["product"][:100])
            for r in rows[:25]
        ]
        super().__init__(placeholder="Choose which license...", options=options)

    async def callback(self, interaction: discord.Interaction):
        key = self.values[0]
        if self.action == "reset_hwid":
            await _do_self_reset_hwid(interaction, key)
        elif self.action == "get_role":
            await _do_get_role(interaction, key)


class KeyPickerView(discord.ui.View):
    def __init__(self, rows: list, action: str):
        super().__init__(timeout=120)
        self.add_item(KeyPickerSelect(rows, action))


async def _do_self_reset_hwid(interaction: discord.Interaction, key: str):
    result = await asyncio.to_thread(_self_reset_hwid_sync, key, interaction.user.id)
    if result == "not_found":
        await interaction.response.send_message("❌ That key doesn't exist.", ephemeral=True)
    elif result == "not_owner":
        await interaction.response.send_message("❌ That key isn't linked to your account.", ephemeral=True)
    elif result.startswith("cooldown:"):
        hours_left = result.split(":")[1]
        await interaction.response.send_message(
            f"⏳ You can reset this key's HWID again in {hours_left} hour(s).", ephemeral=True
        )
    else:
        await interaction.response.send_message(f"♻️ HWID lock cleared for `{key}`. You can activate on a new machine now.", ephemeral=True)


async def _do_get_role(interaction: discord.Interaction, key: str = None):
    active = await asyncio.to_thread(_get_active_licenses_for_user_sync, interaction.user.id)
    if not active:
        await interaction.response.send_message("You don't have an active license, so there's no role to grant.", ephemeral=True)
        return
    if isinstance(interaction.user, discord.Member) and await _apply_license_role(interaction.user):
        await interaction.response.send_message("✅ Role synced.", ephemeral=True)
    else:
        await interaction.response.send_message("Couldn't grant the role -- ask an admin to check the LICENSE_ROLE_ID config/permissions.", ephemeral=True)


class PanelView(discord.ui.View):
    """Persistent view (timeout=None, fixed custom_ids) so the buttons keep
    working across bot restarts once re-registered in on_ready."""

    def __init__(self):
        super().__init__(timeout=None)

    @discord.ui.button(label="Redeem Key", style=discord.ButtonStyle.primary, emoji="🔑", custom_id="panel:redeem")
    async def redeem_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await interaction.response.send_modal(RedeemModal())

    @discord.ui.button(label="Reset HWID", style=discord.ButtonStyle.secondary, emoji="♻️", custom_id="panel:reset_hwid")
    async def reset_hwid_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        rows = await asyncio.to_thread(_get_licenses_for_user_sync, interaction.user.id)
        rows = [r for r in rows if not r["revoked"]]
        if not rows:
            await interaction.response.send_message("You don't have any licenses to reset.", ephemeral=True)
        elif len(rows) == 1:
            await _do_self_reset_hwid(interaction, rows[0]["key"])
        else:
            await interaction.response.send_message("You have multiple licenses -- pick one:", view=KeyPickerView(rows, "reset_hwid"), ephemeral=True)

    @discord.ui.button(label="Get Role", style=discord.ButtonStyle.secondary, emoji="🎭", custom_id="panel:get_role")
    async def get_role_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        await _do_get_role(interaction)

    @discord.ui.button(label="Stats", style=discord.ButtonStyle.secondary, emoji="📊", custom_id="panel:stats")
    async def stats_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        stats = await asyncio.to_thread(_stats_sync)
        embed = discord.Embed(title="📊 License stats", color=discord.Color.gold())
        for k, v in stats.items():
            embed.add_field(name=k.capitalize(), value=str(v), inline=True)
        await interaction.response.send_message(embed=embed, ephemeral=True)

    @discord.ui.button(label="Get Script", style=discord.ButtonStyle.success, emoji="📥", custom_id="panel:get_script")
    async def get_script_btn(self, interaction: discord.Interaction, button: discord.ui.Button):
        active = await asyncio.to_thread(_get_active_licenses_for_user_sync, interaction.user.id)
        if not active:
            await interaction.response.send_message("❌ You need an active license to get the script. Use **Redeem Key** first.", ephemeral=True)
            return
        if SCRIPT_FILE_PATH and os.path.isfile(SCRIPT_FILE_PATH):
            await interaction.response.send_message(
                "✅ Here's your script:", file=discord.File(SCRIPT_FILE_PATH), ephemeral=True
            )
        elif SCRIPT_URL:
            await interaction.response.send_message(f"✅ Here's your download link:\n{SCRIPT_URL}", ephemeral=True)
        else:
            await interaction.response.send_message("Script delivery isn't configured yet -- ask an admin to set SCRIPT_URL or SCRIPT_FILE_PATH.", ephemeral=True)


@bot.tree.command(name="panel", description="Post the self-service license panel in this channel (admin only)")
@_require_admin()
async def panel_cmd(interaction: discord.Interaction):
    embed = discord.Embed(
        title="🔑 License Panel",
        description=(
            "**Redeem Key** -- activate a license key you were given\n"
            "**Reset HWID** -- unlock your key so you can activate it on a new machine\n"
            "**Get Role** -- re-sync your license role if it's missing\n"
            "**Stats** -- see license totals\n"
            "**Get Script** -- download the tool (requires an active license)"
        ),
        color=discord.Color.gold(),
    )
    await interaction.channel.send(embed=embed, view=PanelView())
    await interaction.response.send_message("Panel posted.", ephemeral=True)


# =========================== HTTP VALIDATION API ==========================

async def handle_validate(request: web.Request):
    if API_SECRET and request.headers.get("X-API-Key") != API_SECRET:
        return web.json_response({"valid": False, "reason": "unauthorized"}, status=401)
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"valid": False, "reason": "bad_request"}, status=400)

    key = str(data.get("key", "")).strip().upper()
    hwid = str(data.get("hwid", "")).strip()
    if not key or not hwid:
        return web.json_response({"valid": False, "reason": "missing_key_or_hwid"}, status=400)

    result = await asyncio.to_thread(_validate_sync, key, hwid)
    return web.json_response(result)


async def handle_health(request: web.Request):
    return web.json_response({"status": "ok"})


async def start_web_server():
    app = web.Application()
    app.router.add_post("/api/validate", handle_validate)
    app.router.add_get("/api/health", handle_health)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "0.0.0.0", PORT)
    await site.start()
    log.info(f"Validation API listening on 0.0.0.0:{PORT}")


if __name__ == "__main__":
    if not DISCORD_TOKEN:
        raise SystemExit("DISCORD_TOKEN is not set.")
    if not API_SECRET:
        log.warning(
            "API_SECRET is not set -- your /api/validate endpoint will be reachable "
            "by ANYONE on the internet with no authentication. Set API_SECRET."
        )
    try:
        bot.run(DISCORD_TOKEN)
    except discord.errors.LoginFailure:
        raise SystemExit("LOGIN FAILED: check DISCORD_TOKEN for extra quotes/whitespace or reset it in the Developer Portal.")
