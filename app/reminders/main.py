import json
import os
import secrets
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from . import bot, discord, engine, notify
from .. import site
from .db import db, init, now

load_dotenv()


def start_worker():
    init()
    worker = engine.Worker()
    thread = threading.Thread(target=worker.run, daemon=True)
    app.state.worker = worker
    app.state.thread = thread
    thread.start()
    return worker, thread


def stop_worker(worker, thread):
    worker.stopped.set()
    thread.join(timeout=20)


@asynccontextmanager
async def lifespan(app: FastAPI):
    worker, thread = start_worker()
    try:
        yield
    finally:
        stop_worker(worker, thread)


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(bot.router)
app.mount("/assets", site.ArchiveAssets(directory=site.ASSETS))



@app.middleware("http")
async def security(request: Request, call_next):
    if request.url.path.startswith(("/api/", "/reminders/api/")) and request.method == "POST" and (
        request.headers.get("content-type", "").split(";")[0] != "application/json"
        or request.headers.get("sec-fetch-site") == "cross-site"
    ):
        response = JSONResponse({"detail": "Same-site JSON required"}, 415)
    else:
        response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"
    )
    return response


def current(request: Request) -> sqlite3.Row | None:
    sid = request.cookies.get("reminder_sid")
    if not sid:
        return None
    with db() as c:
        return c.execute(
            """SELECT u.* FROM users u JOIN sessions s ON s.user_id=u.id
            WHERE s.sid=? AND s.created_at>?""", (sid, now() - 604800)
        ).fetchone()


def require_user(request: Request) -> sqlite3.Row:
    user = current(request)
    if user is None:
        raise HTTPException(401, "Sign in with Discord first")
    return user


def scheduler_ready() -> bool:
    thread = getattr(app.state, "thread", None)
    return bool(thread and thread.is_alive() and time.monotonic() - app.state.worker.last_tick < 25)


@app.get("/healthz")
def healthz():
    if not scheduler_ready():
        raise HTTPException(503, "Reminder worker unavailable")
    with db() as c:
        c.execute("SELECT id FROM schedules LIMIT 1").fetchone()
    return {"ok": True, "discord_configured": discord.configured() and notify.configured()}


@app.get("/")
def home():
    return site.page("index.html")


@app.get("/login")
@app.get("/dashboard")
def dashboard():
    return site.page("dashboard.html")


@app.get("/{name}.html")
def archived_html(name: str):
    return site.html_file(f"{name}.html")


app.get("/auth/discord")(discord.start)


@app.get("/auth/discord/callback")
def callback(request: Request, state: str = "", code: str = ""):
    discord_id, guilds = discord.identity(request, state, code)
    sid = secrets.token_urlsafe(32)
    with db() as c:
        uid = c.execute(
            """INSERT INTO users(discord_id,username,guilds,created_at) VALUES(?,?,?,?)
            ON CONFLICT(discord_id) DO UPDATE SET guilds=excluded.guilds RETURNING id""",
            (discord_id, "Discord:" + discord_id, guilds, now()),
        ).fetchone()[0]
        c.execute("DELETE FROM sessions WHERE created_at<=? OR sid=?", (now() - 604800, request.cookies.get("reminder_sid")))
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (sid, uid, now()))
    response = RedirectResponse("/reminders/dashboard", 303)
    response.delete_cookie("reminder_oauth")
    response.set_cookie("reminder_sid", sid, httponly=True, samesite="lax",
                        secure=discord.base().startswith("https:"), max_age=604800)
    return response


@app.post("/api/logout")
def logout(request: Request):
    user = require_user(request)
    with db() as c:
        c.execute("DELETE FROM sessions WHERE user_id=? AND sid=?", (user["id"], request.cookies["reminder_sid"]))
    response = JSONResponse({"ok": True})
    response.delete_cookie("reminder_sid")
    return response


class Schedule(BaseModel):
    guild_id: str = Field(pattern=r"^[0-9]{15,20}$")
    listing: Literal["DISBOARD", "Discadia", "OneBump"]
    interval_minutes: int = Field(ge=15, le=10080)


@app.post("/api/schedules", status_code=201)
def create(request: Request, payload: Schedule):
    user = require_user(request)
    guild = next((g for g in json.loads(user["guilds"]) if g["id"] == payload.guild_id), None)
    if guild is None:
        raise HTTPException(403, "Choose a server you manage in Discord")
    if payload.listing == "DISBOARD" and payload.interval_minutes < 120:
        raise HTTPException(400, "Use at least 120 minutes for DISBOARD")
    try:
        with db() as c:
            schedule = c.execute(
                """INSERT INTO schedules(user_id,guild_id,guild_name,listing,interval_minutes)
                VALUES(?,?,?,?,?) RETURNING id""",
                (user["id"], guild["id"], guild["name"], payload.listing, payload.interval_minutes),
            ).fetchone()[0]
    except sqlite3.IntegrityError:
        raise HTTPException(409, "There is already a reminder for this server and listing") from None
    return {"id": schedule}


@app.post("/api/schedules/{schedule_id}/{action}")
def schedule_action(request: Request, schedule_id: int, action: Literal["start", "pause", "done", "delete"]):
    user = require_user(request)
    with db() as c:
        row = c.execute(
            "SELECT * FROM schedules WHERE user_id=? AND id=?", (user["id"], schedule_id)
        ).fetchone()
        if row is None:
            raise HTTPException(404, "Reminder not found")
        if row["state"] == "sending":
            raise HTTPException(409, "Delivery in progress; try again in a moment")
        if action == "delete":
            c.execute("DELETE FROM schedules WHERE id=?", (schedule_id,))
        elif action == "pause":
            c.execute("UPDATE schedules SET state='paused' WHERE id=?", (schedule_id,))
        else:
            if row["guild_id"] not in {g["id"] for g in json.loads(user["guilds"])}:
                raise HTTPException(403, "This server is no longer in your manageable servers")
            if not notify.configured():
                raise HTTPException(503, "Official Discord bot is not configured")
            if action == "start" and row["state"] not in ("paused", "attention"):
                raise HTTPException(409, "This reminder has already started")
            if action == "done":
                c.execute("INSERT INTO activity(schedule_id,ts,result) VALUES(?,?,'Bump reported by owner')",
                          (schedule_id, now()))
                c.execute("UPDATE schedules SET last_bump=? WHERE id=?", (now(), schedule_id))
            due = now() + row["interval_minutes"] * 60
            c.execute("UPDATE schedules SET state='running',due_at=?,retries=0 WHERE id=?", (due, schedule_id))
    return {"ok": True}
