import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.reminders import bot, engine, notify
from app.reminders.db import db, init, now
from app.reminders.main import app

GUILD = "111111111111111111"


class ReminderTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        environment = patch.dict(os.environ, {
            "REMINDERS_DB_PATH": str(Path(directory.name) / "reminders.db"),
            "BOT_TOKEN": "fixture-bot-only",
            "BOT_PUBLIC_KEY": "",
            "PUBLIC_URL": "http://testserver",
            "DISCORD_CLIENT_ID": "fixture",
            "DISCORD_CLIENT_SECRET": "fixture",
        })
        environment.start()
        self.addCleanup(environment.stop)
        init()
        with db() as c:
            self.owner = c.execute(
                "INSERT INTO users(discord_id,username,guilds,created_at) VALUES('111','owner',?,?) RETURNING id",
                (json.dumps([{"id": GUILD, "name": "Fixture Guild"}]), now()),
            ).fetchone()[0]
            c.execute("INSERT INTO sessions VALUES('owner-session',?,?)", (self.owner, now()))
            c.execute("INSERT INTO users VALUES(2,'222','other','[]',?)", (now(),))
            c.execute("INSERT INTO sessions VALUES('other-session',2,?)", (now(),))
        self.client = TestClient(app, cookies={"reminder_sid": "owner-session"})
        self.addCleanup(self.client.close)

    def create(self, interval=120):
        response = self.client.post("/api/schedules", json={
            "guild_id": GUILD, "listing": "DISBOARD", "interval_minutes": interval,
        })
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["id"]

    def due(self, schedule_id):
        self.client.post(f"/api/schedules/{schedule_id}/start", json={}).raise_for_status()
        with db() as c:
            c.execute("UPDATE schedules SET due_at=? WHERE id=?", (now() - 1, schedule_id))

    def test_ownership_and_guild_selection(self):
        schedule = self.create()
        payload = {"guild_id": GUILD, "listing": "DISBOARD", "interval_minutes": 120}
        with TestClient(app, cookies={"reminder_sid": "other-session"}) as other:
            self.assertEqual(other.post("/api/schedules", json=payload).status_code, 403)
            self.assertEqual(other.post(f"/api/schedules/{schedule}/delete", json={}).status_code, 404)
            self.assertNotIn("Fixture Guild", other.get("/dashboard").text)
        self.assertEqual(self.client.post("/api/schedules", json=payload).status_code, 409)
        payload["interval_minutes"] = 15
        self.assertEqual(self.client.post("/api/schedules", json=payload).status_code, 400)

    def test_delivered_reminder_waits_for_owner(self):
        schedule = self.create()
        self.due(schedule)
        with patch("app.reminders.notify.send_reminder", return_value=notify.Delivery("Reminder delivered", "message-1")) as send:
            engine.tick()
            engine.tick()
        send.assert_called_once_with("111", "DISBOARD", "Fixture Guild")
        with db() as c:
            row = c.execute("SELECT * FROM schedules WHERE id=?", (schedule,)).fetchone()
            self.assertEqual(row["state"], "awaiting")
            self.assertIsNone(row["last_bump"])
            self.assertEqual(c.execute("SELECT message_id FROM activity").fetchone()[0], "message-1")
        self.client.post(f"/api/schedules/{schedule}/done", json={}).raise_for_status()
        with db() as c:
            row = c.execute("SELECT * FROM schedules WHERE id=?", (schedule,)).fetchone()
            self.assertEqual(row["state"], "running")
            self.assertGreaterEqual(row["due_at"], row["last_bump"] + 7200)

    def test_rate_limit_and_uncertain_delivery(self):
        schedule = self.create()
        self.due(schedule)
        with patch("app.reminders.notify.send_reminder", return_value=notify.Delivery("Rate limit", retry_after=60)):
            engine.tick()
        with db() as c:
            self.assertEqual(c.execute("SELECT retries FROM schedules").fetchone()[0], 1)
            c.execute("UPDATE schedules SET due_at=?", (now() - 1,))
        with patch("app.reminders.notify.send_reminder", return_value=notify.Delivery("Delivery uncertain")) as send:
            engine.tick()
            engine.tick()
        send.assert_called_once()
        with db() as c:
            self.assertEqual(c.execute("SELECT state FROM schedules").fetchone()[0], "attention")

    def test_outbound_discord_requests_use_official_bot_and_no_mentions(self):
        requests = []
        def transport(request):
            payload = json.loads(request.content)
            requests.append((request.url.path, payload))
            self.assertEqual(request.headers["Authorization"], "Bot fixture-bot-only")
            if request.url.path.endswith("/users/@me/channels"):
                return httpx.Response(200, json={"id": "1234"})
            return httpx.Response(200, json={"id": "5678"})

        client = httpx.Client(base_url=notify.API, headers={"Authorization": "Bot fixture-bot-only"},
                              transport=httpx.MockTransport(transport))
        with patch("app.reminders.notify.httpx.Client", return_value=client):
            result = notify.send_reminder("111", "DISBOARD", "<@everyone>")
        self.assertEqual(result.message_id, "5678")
        self.assertEqual(requests[0][1], {"recipient_id": "111"})
        self.assertEqual(requests[1][0], "/api/v10/channels/1234/messages")
        self.assertEqual(requests[1][1]["allowed_mentions"], {"parse": []})

    def test_signature_required_for_ping(self):
        self.assertEqual(self.client.post("/discord/interactions", json={"type": 1}).status_code, 401)
        private = Ed25519PrivateKey.generate()
        raw = b'{"type":1}'
        timestamp = str(now())
        signature = private.sign(timestamp.encode() + raw).hex()
        with patch.dict(os.environ, BOT_PUBLIC_KEY=private.public_key().public_bytes_raw().hex()):
            response = self.client.post("/discord/interactions", content=raw, headers={
                "x-signature-ed25519": signature, "x-signature-timestamp": timestamp,
            })
            tampered = bot.valid(signature, timestamp, b'{"type":2}')
        self.assertEqual(response.json(), {"type": 1})
        self.assertFalse(tampered)

    def test_oauth_populates_manageable_servers_and_creates_session(self):
        def transport(request):
            if request.url.path.endswith("/oauth2/token"):
                return httpx.Response(200, json={"access_token": "synthetic-oauth"})
            self.assertEqual(request.headers["Authorization"], "Bearer synthetic-oauth")
            if request.url.path.endswith("/users/@me"):
                return httpx.Response(200, json={"id": "333"})
            self.assertTrue(request.url.path.endswith("/users/@me/guilds"))
            return httpx.Response(200, json=[
                {"id": GUILD, "name": "Manageable server", "permissions": "32"},
                {"id": "222222222222222222", "name": "Unmanageable server", "permissions": "0"},
            ])

        with TestClient(app) as browser:
            start = browser.get("/auth/discord", follow_redirects=False)
            self.assertEqual(start.status_code, 307)
            state = browser.cookies["reminder_oauth"]
            client = httpx.Client(base_url="https://discord.com/api/v10/", transport=httpx.MockTransport(transport))
            with patch("app.reminders.discord.httpx.Client", return_value=client):
                callback = browser.get(
                    "/auth/discord/callback", params={"state": state, "code": "synthetic"}, follow_redirects=False
                )
            self.assertEqual(callback.status_code, 303)
            with db() as c:
                saved = json.loads(c.execute("SELECT guilds FROM users WHERE discord_id='333'").fetchone()[0])
            self.assertEqual([g["name"] for g in saved], ["Manageable server"])
            self.assertEqual(browser.post("/api/schedules", json={
                "guild_id": "222222222222222222", "listing": "DISBOARD", "interval_minutes": 120,
            }).status_code, 403)
            self.assertEqual(browser.get("/auth/discord/callback", params={
                "state": state, "code": "synthetic"
            }).status_code, 400)

    def test_reload_does_not_resend_interrupted_delivery(self):
        self.create()
        with db() as c:
            c.execute("UPDATE schedules SET state='sending'")
        init()
        init()
        with db() as c:
            self.assertEqual(c.execute("SELECT state FROM schedules").fetchone()[0], "attention")
            self.assertEqual(c.execute("SELECT result FROM activity").fetchall()[0][0], "Delivery uncertain")
            self.assertEqual(c.execute("SELECT count(*) FROM activity").fetchone()[0], 1)

    def test_refuses_to_touch_existing_live_db(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "legacy.db")
            with sqlite3.connect(path) as connection:
                connection.execute("PRAGMA user_version=2")
                connection.execute("CREATE TABLE legacy (note TEXT)")
            with patch.dict(os.environ, REMINDERS_DB_PATH=path):
                with self.assertRaisesRegex(RuntimeError, "separate file"):
                    init()
            with sqlite3.connect(path) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 2)
                self.assertEqual(connection.execute("SELECT name FROM sqlite_master").fetchall(), [("legacy",)])
