import os, json, sqlite3, secrets, hashlib, logging
from contextlib import asynccontextmanager
from typing import AsyncIterator, Literal, Any

from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response, HTTPException
from fastapi.responses import JSONResponse, RedirectResponse, PlainTextResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, ConfigDict

from . import billing, bot, catalog, discord, engine, executor, health, metrics, provision, site
from .db import db, init, now, read_counter
from .vault import seal
from .reminders import main as reminder_app

load_dotenv()
logging.basicConfig(format="%(asctime)s  %(message)s", datefmt="%H:%M:%S", level=os.getenv("LOG_LEVEL", "INFO"))
logging.getLogger("httpx").setLevel(logging.WARNING)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    init()
    reminder_worker, reminder_thread = reminder_app.start_worker()
    app.state.runner = engine.Runner()
    try:
        app.state.runner.start()
        await bot.register_commands()
        yield
    finally:
        app.state.runner.shutdown()
        reminder_app.stop_worker(reminder_worker, reminder_thread)


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
for prefix in ("/assets", "/fr/assets", "/de/assets", "/guides/assets", "/fr/guides/assets", "/de/guides/assets"):
    app.mount(prefix, site.ArchiveAssets(directory=site.ASSETS))
app.include_router(bot.router)
app.mount("/reminders", reminder_app.app)

SECURITY = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; img-src 'self' https://cdn.discordapp.com data:"}
GUARDED = {"/dashboard", "/accounts", "/activity", "/servers", "/billing", "/settings", "/team"}


def secured(res: Response) -> Response:
    res.headers.update(SECURITY)
    return res


@app.middleware("http")
async def guard(r: Request, call_next: Any) -> Response:
    p = r.url.path
    if p.startswith("/api/") or p in GUARDED or p.startswith("/server/"):
        from starlette.concurrency import run_in_threadpool
        try:
            user = await run_in_threadpool(current, r.cookies.get("sid", ""))
        except sqlite3.Error:
            return secured(JSONResponse({"detail": "Database unavailable"}, 503))
        if not user:
            return secured(JSONResponse({"detail": "Sign in required"}, 401) if p.startswith("/api/") else RedirectResponse("/login"))
        r.state.uid, r.state.username = user[0], user[1]
    if r.method == "POST" and (r.headers.get("content-type", "").split(";")[0] != "application/json"
                               or r.headers.get("sec-fetch-site") == "cross-site"):
        return secured(JSONResponse({"detail": "Same-site JSON required"}, 415))
    return secured(await call_next(r))


def current(sid: str):
    with db() as c:
        return c.execute("SELECT users.id,username FROM sessions JOIN users ON user_id=users.id "
                         "WHERE sid=? AND sessions.created_at>?", (sid, now() - 604800)).fetchone()


@app.exception_handler(sqlite3.Error)
async def failure(r: Request, e: sqlite3.Error) -> Response:
    if isinstance(e, sqlite3.IntegrityError):
        return JSONResponse({"detail": "Already exists"}, 400)
    logging.error("[db] %s", type(e).__name__)
    return JSONResponse({"detail": "Database unavailable"}, 503)


def ready() -> bool:
    runner = getattr(getattr(app, "state", None), "runner", None)
    return bool(runner and runner.thread and runner.thread.is_alive() and runner.heartbeat.healthy())


@app.get("/healthz")
def healthz() -> dict[str, bool]:
    if not ready():
        raise HTTPException(503, "Scheduler unavailable")
    with db() as c:
        c.execute("SELECT id FROM servers LIMIT 1")
    return {"ok": True, "live": True}


@app.get("/metrics")
def prom() -> PlainTextResponse:
    return PlainTextResponse(metrics.snapshot())


def session(uid: int, res: Response) -> Response:
    sid = secrets.token_urlsafe(32)
    with db() as c:
        c.execute("DELETE FROM sessions WHERE created_at<=?", (now() - 604800,))
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (sid, uid, now()))
    res.set_cookie("sid", sid, secure=discord.base().startswith("https:"), httponly=True, samesite="lax", max_age=604800)
    return res


class Credentials(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{3,32}$")
    password: str = Field(min_length=8, max_length=256)


def digest(pw: str, salt: str) -> str:
    return salt + ":" + hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 120000).hex()


def client_of(r: Request) -> str:
    if os.getenv("TRUST_PROXY", "0") == "1":
        hops = [h.strip() for h in r.headers.get("x-forwarded-for", "").split(",") if h.strip()]
        if hops:
            return hops[-1][:64]
    return r.client.host if r.client else "unknown"


def registration_open(c) -> bool:
    if os.getenv("REGISTRATION_OPEN", "1") != "0":
        return True
    return c.execute("SELECT 1 FROM users LIMIT 1").fetchone() is None


def throttle(client: str, key: str, limit: int, window: int) -> None:
    t = now()
    with db() as c:
        c.execute("DELETE FROM login_attempts WHERE ts<=?", (t - 3600,))
        count, oldest = c.execute("SELECT count(*),min(ts) FROM login_attempts WHERE client=? AND username=? AND ts>?",
                                  (client, key, t - window)).fetchone()
        if count < limit:
            c.execute("INSERT INTO login_attempts VALUES(?,?,?)", (client, key, t))
            return
    wait = oldest + window - t
    raise HTTPException(429, f"Too many attempts. Retry in {wait} seconds.", headers={"Retry-After": str(wait)})


@app.post("/register")
def register(r: Request, b: Credentials) -> Response:
    throttle(client_of(r), "register", 10, 3600)
    hashed = digest(b.password, secrets.token_hex(16))
    try:
        with db() as c:
            if not registration_open(c):
                raise HTTPException(403, "Registration is closed")
            uid = c.execute("INSERT INTO users(username,pw_hash,created_at) VALUES(?,?,?) RETURNING id",
                            (b.username, hashed, now())).fetchone()[0]
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Username already taken") from None
    return session(uid, JSONResponse({"ok": True}))


@app.post("/login")
def login(r: Request, b: Credentials) -> Response:
    throttle(client_of(r), "login:" + b.username, 8, 300)
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE username=?", (b.username,)).fetchone()
    stored = u["pw_hash"] if u else "00" * 16
    if not secrets.compare_digest(digest(b.password, stored.split(":")[0]), stored):
        raise HTTPException(401, "Invalid username or password")
    return session(u["id"], JSONResponse({"ok": True}))


@app.post("/api/logout")
def logout(r: Request) -> Response:
    with db() as c:
        c.execute("DELETE FROM sessions WHERE sid=?", (r.cookies["sid"],))
    res = JSONResponse({"ok": True})
    res.delete_cookie("sid")
    return res


app.get("/auth/discord")(discord.start)


@app.get(os.getenv("OAUTH_REDIRECT", "/auth/discord/callback"))
def callback(request: Request, state: str = "", code: str = "") -> Response:
    uid, guilds = discord.identity(request, state, code)
    with db() as c:
        user = c.execute("INSERT INTO users(discord_id,username,guilds,created_at) VALUES(?,?,?,?) "
                         "ON CONFLICT(discord_id) DO UPDATE SET guilds=excluded.guilds RETURNING id",
                         (uid, "Discord:" + uid, guilds, now())).fetchone()[0]
    res = RedirectResponse("/dashboard", 303)
    res.delete_cookie("oauth")
    return session(user, res)


@app.get("/")
def root() -> Response:
    return site.page("index.html")


@app.get("/features")
def features() -> Response:
    return site.page("features.html")


@app.get("/faq")
def faq() -> Response:
    return site.page("faq.html")


@app.get("/purchase")
def purchase(plan: int = 0, trial: int = 0, quote: int = 0) -> Response:
    if trial:
        return site.page("purchase_trial_1.html")
    if plan in (1, 3, 6):
        return site.page(f"purchase_plan_{plan}.html")
    if plan == 12 and quote:
        return site.page("purchase_plan_12_quote_1.html")
    return site.page("purchase.html")


@app.get("/preview")
def preview_page() -> Response:
    return site.page("index.html")


@app.get("/guides/{slug}")
def guide(slug: str) -> Response:
    if slug.endswith(".html"):
        return site.html_file(slug)
    if slug not in {"disboard-auto-bump", "disboard-bump-cooldown", "discord-bump-bots"}:
        raise HTTPException(404, "Page not found")
    return site.page(f"guides_{slug}.html")


@app.get("/fr")
@app.get("/de")
def language_home(request: Request) -> Response:
    return site.page(request.url.path[1:] + ".html")


@app.get("/fr/guides/{slug}")
@app.get("/de/guides/{slug}")
def language_guide(request: Request, slug: str) -> Response:
    if slug.endswith(".html"):
        return site.html_file(slug)
    if slug not in {"disboard-auto-bump", "disboard-bump-cooldown", "discord-bump-bots"}:
        raise HTTPException(404, "Page not found")
    language = request.url.path.split("/")[1]
    return site.page(f"{language}_guides_{slug}.html")


@app.get("/fr/{name}")
@app.get("/de/{name}")
def language_page(request: Request, name: str) -> Response:
    if name.endswith(".html"):
        return site.html_file(name)
    if name not in {"features", "faq"}:
        raise HTTPException(404, "Page not found")
    language = request.url.path.split("/")[1]
    return site.page(f"{language}_{name}.html")


@app.get("/{name}.html")
def archived_html(name: str) -> Response:
    return site.html_file(f"{name}.html")


@app.get("/terms")
@app.get("/privacy")
@app.get("/refunds")
def legal(request: Request) -> Response:
    return site.page(request.url.path[1:] + ".html")


@app.get("/ghost.png")
def ghost() -> Response:
    return site.page_asset("ghost_6.png")


@app.get("/brands/{name}")
def brand(name: str) -> Response:
    assets = {"disboard.png": "disboard_8.png", "paypal.svg": "paypal_13.svg",
              "bitcoin.svg": "bitcoin_10.svg", "solana.svg": "solana_11.svg",
              "litecoin.svg": "litecoin_14.svg", "binance.svg": "binance_12.svg",
              "visa.svg": "visa_17.svg"}
    if name not in assets:
        raise HTTPException(404, "Asset not found")
    return site.page_asset(assets[name])


class Waitlist(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@app.post("/api/waitlist")
async def waitlist(b: Waitlist) -> dict[str, bool]:
    await billing.join_waitlist(b.email.lower())
    return {"ok": True}


class Invite(BaseModel):
    invite: str = Field(min_length=2, max_length=64)


@app.post("/api/preview")
def preview_invite(b: Invite) -> dict[str, Any]:
    data = discord.resolve_invite(b.invite.rstrip("/").split("/")[-1])
    data["bot_choices"] = [{"name": n, "cooldown": catalog.get(n)["cooldown"]} for n in catalog.names()]
    return data


@app.get("/api/live")
def live() -> dict[str, int]:
    return {"bumps": read_counter("bumps_total")}


@app.get("/login")
@app.get("/dashboard")
@app.get("/servers")
@app.get("/billing")
@app.get("/settings")
@app.get("/team")
@app.get("/accounts")
@app.get("/activity")
@app.get("/server/{server_id}")
def page(request: Request, server_id: int | None = None) -> Response:
    if request.url.path != "/login":
        with db() as c:
            c.execute("INSERT OR IGNORE INTO preferences(user_id) VALUES(?)", (request.state.uid,))
            if server_id is not None:
                owned(c, request.state.uid, server_id)
    return site.page("dashboard.html")


def owned(c, uid: int, id: int):
    s = c.execute("SELECT * FROM servers WHERE id=? AND user_id=?", (id, uid)).fetchone()
    if not s:
        raise HTTPException(404, "Server not found")
    return s


class Token(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    label: str = Field(min_length=1, max_length=40)
    token: str = Field(min_length=20, max_length=200)
    proxy: str = Field(default="", max_length=200)


@app.post("/api/accounts")
async def add_account(r: Request, b: Token) -> dict[str, int]:
    try:
        me = await executor.identity(b.token)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    with db() as c:
        aid = c.execute("INSERT INTO accounts(user_id,label,token_enc,discord_user_id,discord_username,avatar,proxy,created_at) "
                        "VALUES(?,?,?,?,?,?,?,?) RETURNING id",
                        (r.state.uid, b.label, seal(b.token), me["id"], me["username"], me.get("avatar"), b.proxy, now())).fetchone()[0]
    return {"id": aid}


@app.post("/api/accounts/{id}/{action}")
def account(r: Request, id: int, action: Literal["delete", "toggle", "verify"]) -> dict[str, bool]:
    with db() as c:
        if not c.execute("SELECT 1 FROM accounts WHERE id=? AND user_id=?", (id, r.state.uid)).fetchone():
            raise HTTPException(404, "Profile not found")
        if action == "delete":
            c.execute("DELETE FROM accounts WHERE id=?", (id,))
        elif action == "toggle":
            c.execute("UPDATE accounts SET enabled=NOT enabled WHERE id=?", (id,))
        else:
            c.execute("UPDATE accounts SET status='ready',consecutive_fails=0,last_error=NULL WHERE id=?", (id,))
    return {"ok": True}


class Setup(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    invite: str = Field(default="", max_length=200)
    guild_name: str = Field(min_length=1, max_length=100)
    guild_id: str = Field(default="", pattern="^[0-9]{0,20}$")
    channel_name: str = Field(default="bump", min_length=1, max_length=100)
    bot_name: str = Field(min_length=1, max_length=40)
    group_name: str = Field(default="", max_length=50)
    extra_min: int = Field(default=62, ge=0, le=1800)
    extra_max: int = Field(default=300, ge=0, le=3600)


@app.post("/api/servers")
def create(r: Request, b: Setup) -> dict[str, Any]:
    if not billing.allow(r.state.uid):
        raise HTTPException(402, "No free slot. Choose a plan.")
    bot = catalog.get(b.bot_name)
    with db() as c:
        sub = c.execute("SELECT id FROM subscriptions WHERE user_id=? AND status IN ('active','trial') ORDER BY id", (r.state.uid,)).fetchone()
        sid = c.execute("INSERT INTO servers(user_id,guild_id,guild_name,channel_name,channel_id,bot_name,group_name,app_id,"
                        "extra_min,extra_max,next_bump,created_at,subscription_id,state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'provisioning') RETURNING id",
                        (r.state.uid, b.guild_id or secrets.token_hex(10), b.guild_name, b.channel_name, "",
                         b.bot_name, b.group_name, bot["app_id"], b.extra_min, b.extra_max, now(), now(),
                         sub[0] if sub else None)).fetchone()[0]
    return {"id": sid}


@app.post("/api/servers/{id}/install")
async def install(r: Request, id: int) -> dict[str, str]:
    with db() as c:
        server = dict(owned(c, r.state.uid, id))
    state, detail = await provision.ensure_bot(server)
    return {"state": state, "detail": detail, "url": provision.install_url(server["guild_id"])}


@app.post("/api/servers/{id}/setup")
async def run_setup(r: Request, id: int) -> dict[str, str]:
    with db() as c:
        server = dict(owned(c, r.state.uid, id))
    return await provision.setup(server)


@app.post("/api/servers/{id}/edit")
def edit(r: Request, id: int, b: Setup) -> dict[str, bool]:
    with db() as c:
        owned(c, r.state.uid, id)
        c.execute("UPDATE servers SET guild_name=?,channel_name=?,bot_name=?,app_id=?,group_name=?,extra_min=?,extra_max=? WHERE id=?",
                  (b.guild_name, b.channel_name, b.bot_name, catalog.get(b.bot_name)["app_id"], b.group_name,
                   b.extra_min, b.extra_max, id))
    return {"ok": True}


class Channel(BaseModel):
    channel_id: str = Field(pattern=r"^[0-9]{15,20}$")
    channel_name: str = Field(min_length=1, max_length=100)


@app.post("/api/servers/{id}/channel")
async def change_channel(r: Request, id: int, b: Channel) -> dict[str, bool]:
    with db() as c:
        server = dict(owned(c, r.state.uid, id))
        if server["last_channel_change"] and server["last_channel_change"] > now() - 86400:
            raise HTTPException(429, "Channel can change once a day")
        accounts = [dict(x) for x in c.execute("SELECT * FROM accounts WHERE user_id=? AND enabled=1 AND token_enc IS NOT NULL",
                                               (r.state.uid,))]
    for a in accounts:
        ok, detail = await executor.probe_channel(a, server["guild_id"], b.channel_id)
        if not ok:
            raise HTTPException(409, f"{a['label']}: {detail}")
        await provision.overwrite(b.channel_id, a["discord_user_id"], provision.ACCOUNT_ALLOW)
    with db() as c:
        c.execute("UPDATE servers SET channel_id=?,channel_name=?,last_channel_change=? WHERE id=?",
                  (b.channel_id, b.channel_name, now(), id))
    return {"ok": True}


class State(BaseModel):
    state: Literal["running", "paused"]


@app.post("/api/servers/{id}/state")
async def change(r: Request, id: int, b: State) -> dict[str, bool]:
    with db() as c:
        server = dict(owned(c, r.state.uid, id))
    if b.state == "running":
        status, detail = await health.check(server)
        if status == "broken":
            raise HTTPException(409, detail)
    with db() as c:
        owned(c, r.state.uid, id)
        c.execute("UPDATE servers SET state=?,next_bump=? WHERE id=?",
                  (b.state, now() if b.state == "running" else server["next_bump"], id))
    return {"ok": True}


class SimOpt(BaseModel):
    queued: bool | None = None
    cycle: bool | None = None


@app.post("/api/servers/{id}/simulation")
def simulation(r: Request, id: int, b: SimOpt) -> dict[str, bool]:
    with db() as c:
        server = owned(c, r.state.uid, id)
        if b.queued and server["state"] != "running":
            raise HTTPException(409, "Start this server first")
        c.execute("INSERT OR IGNORE INTO simulation_options(server_id) VALUES(?)", (id,))
        c.execute("UPDATE simulation_options SET queued=coalesce(?,queued),cycle=coalesce(?,cycle) WHERE server_id=?",
                  (b.queued, b.cycle, id))
    return {"ok": True}


@app.post("/api/servers/{id}/{action}")
def action(r: Request, id: int, action: Literal["delete", "bump", "retry"]) -> dict[str, bool]:
    with db() as c:
        s = owned(c, r.state.uid, id)
        if action == "delete":
            c.execute("DELETE FROM servers WHERE id=?", (id,))
        else:
            if s["state"] == "paused":
                raise HTTPException(409, "Start this server first")
            c.execute("UPDATE servers SET next_bump=?,last_result='manual' WHERE id=?", (now(), id))
    return {"ok": True}


@app.get("/api/servers/{id}/health")
async def health_one(r: Request, id: int) -> dict[str, str]:
    with db() as c:
        server = dict(owned(c, r.state.uid, id))
    status, detail = await health.check(server)
    return {"status": status, "detail": detail}


@app.get("/api/servers")
def servers(r: Request) -> list[dict[str, Any]]:
    with db() as c:
        return [dict(s) for s in c.execute(
            "SELECT s.*,CASE WHEN state='running' THEN max(0,next_bump-?) END eta FROM servers s WHERE user_id=? ORDER BY s.id DESC",
            (now(), r.state.uid))]


@app.get("/api/guilds")
def guilds(r: Request) -> list[dict[str, str]]:
    with db() as c:
        used = {s[0] for s in c.execute("SELECT guild_id FROM servers WHERE user_id=?", (r.state.uid,))}
        return [g for g in json.loads(c.execute("SELECT guilds FROM users WHERE id=?", (r.state.uid,)).fetchone()[0])
                if g["id"] not in used]


class Plan(BaseModel):
    slots: int = Field(ge=1, le=100)
    kind: Literal["monthly", "lifetime"] = "monthly"


@app.post("/api/billing/checkout")
def checkout(r: Request, b: Plan) -> dict[str, str]:
    with db() as c:
        email = c.execute("SELECT email FROM preferences WHERE user_id=?", (r.state.uid,)).fetchone()
    return {"url": billing.checkout(r.state.uid, email["email"] if email else "", b.slots, b.kind)}


class Crypto(BaseModel):
    slots: int = Field(ge=1, le=100)
    asset: Literal["btc", "sol", "ltc", "usdt"]


@app.post("/api/billing/crypto")
async def crypto(r: Request, b: Crypto) -> dict[str, Any]:
    raise HTTPException(503, "Crypto payments are unavailable until transaction verification is configured")


@app.post("/api/billing/confirm")
async def confirm(ref: str, txid: str = "") -> dict[str, bool]:
    raise HTTPException(503, "Crypto payments are unavailable until transaction verification is configured")


@app.post("/api/billing/trial")
async def trial(r: Request) -> dict[str, bool]:
    return {"ok": await billing.grant_trial(r.state.uid)}


@app.post("/stripe/webhook")
async def stripe_hook(request: Request) -> dict[str, bool]:
    await billing.settle_stripe(billing.verify(await request.body(), request.headers.get("stripe-signature", "")))
    return {"ok": True}


FIELD_LABELS = {"guild_name": "server name", "guild_id": "server ID", "channel_name": "channel name",
                "channel_id": "channel ID", "bot_name": "listing bot", "group_name": "spacing group",
                "label": "profile label", "username": "username", "password": "password",
                "current": "current password", "name": "name", "email": "email", "extra": "extra controls",
                "reminders": "reminders", "state": "state", "token": "token", "slots": "plan"}


@app.exception_handler(RequestValidationError)
async def invalid(r: Request, e: RequestValidationError) -> Response:
    names = []
    for error in e.errors():
        parts = [str(x) for x in error["loc"] if x not in ("body", "query", "path")]
        label = FIELD_LABELS.get(parts[-1] if parts else "input", (parts[-1] if parts else "input").replace("_", " "))
        if label not in names:
            names.append(label)
    return JSONResponse({"detail": "Check " + ", ".join(names)}, 400)


@app.get("/api/summary")
def summary(r: Request) -> dict[str, Any]:
    with db() as c:
        uid = r.state.uid
        return dict(scheduler=ready(),
                    times=[x[0] for x in c.execute("SELECT ts FROM bumps b JOIN servers s ON b.server_id=s.id "
                                                   "WHERE s.user_id=? AND b.ok=1 AND ts>=?", (uid, now() - 8 * 86400))],
                    accounts=[dict(a) for a in c.execute("SELECT label,enabled,status FROM accounts WHERE user_id=? ORDER BY id", (uid,))])


class Preferences(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=40)
    email: str = Field(max_length=254, pattern=r"^$|^[^@\s]+@[^@\s]+\.[^@\s]+$")
    extra: bool
    reminders: bool
    slots: int = Field(ge=1, le=100)


@app.post("/api/preferences")
def preferences(r: Request, b: Preferences) -> dict[str, bool]:
    with db() as c:
        c.execute("INSERT OR REPLACE INTO preferences(user_id,name,email,extra,reminders,slots) VALUES(?,?,?,?,?,?)",
                  (r.state.uid, b.name, b.email, b.extra, b.reminders, b.slots))
    return {"ok": True}


class NewPassword(BaseModel):
    current: str = Field(max_length=256)
    password: str = Field(min_length=8, max_length=256)


@app.post("/api/security/password")
def change_password(r: Request, b: NewPassword) -> dict[str, bool]:
    uid = r.state.uid
    with db() as c:
        old = c.execute("SELECT pw_hash FROM users WHERE id=?", (uid,)).fetchone()[0]
    if not old or not secrets.compare_digest(digest(b.current, old.split(":")[0]), old):
        raise HTTPException(403, "Check your current password")
    hashed = digest(b.password, secrets.token_hex(16))
    with db() as c:
        if not c.execute("UPDATE users SET pw_hash=? WHERE id=? AND pw_hash=?", (hashed, uid, old)).rowcount:
            raise HTTPException(409, "Try again")
        c.execute("DELETE FROM sessions WHERE user_id=? AND sid<>?", (uid, r.cookies["sid"]))
    return {"ok": True}


@app.post("/api/security/sessions")
def sign_out_others(r: Request) -> dict[str, bool]:
    with db() as c:
        c.execute("DELETE FROM sessions WHERE user_id=? AND sid<>?", (r.state.uid, r.cookies["sid"]))
    return {"ok": True}


class Member(BaseModel):
    username: str = Field(min_length=1, max_length=64)


@app.post("/api/team/{action}")
def team(r: Request, action: Literal["share", "remove"], b: Member) -> dict[str, bool]:
    with db() as c:
        member = c.execute("SELECT id FROM users WHERE username=? AND id!=?", (b.username, r.state.uid)).fetchone()
        if not member:
            raise HTTPException(400, "Enter another local username")
        if action == "share":
            c.execute("INSERT INTO viewers VALUES(?,?)", (r.state.uid, member[0]))
        else:
            c.execute("DELETE FROM viewers WHERE owner=? AND member=?", (r.state.uid, member[0]))
    return {"ok": True}
