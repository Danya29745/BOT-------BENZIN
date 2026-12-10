from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from aiohttp import web
from aiogram import Bot, Dispatcher, F
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.filters import Command, CommandStart
from aiogram.types import (
    CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup,
    KeyboardButton, MenuButtonWebApp, Message, ReplyKeyboardMarkup,
    WebAppInfo, FSInputFile,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("suveren.telegram")

# Пакет suveren лежит в src/ рядом с main.py: подключаем его без установки через pip.
_SRC_DIR = str(Path(__file__).resolve().parent / "src")
os.environ["PYTHONPATH"] = _SRC_DIR + (os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else "")

BOT_TOKEN = (
    os.getenv("BOT_TOKEN")
    or os.getenv("TELEGRAM_BOT_TOKEN")
    or os.getenv("API_TOKEN")
)
WEBAPP_URL = os.getenv("WEBAPP_URL", "").rstrip("/")
PORT = int(os.getenv("PORT", "3000"))
DATA_DIR = Path(os.getenv("DATA_DIR", "/app/data"))
os.environ.setdefault("SUVEREN_CACHE", str(DATA_DIR / "cache"))
JOBS_DIR = DATA_DIR / "jobs"
JOBS_DIR.mkdir(parents=True, exist_ok=True)

bot = (
    Bot(BOT_TOKEN, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
    if BOT_TOKEN else None
)
dp = Dispatcher()
jobs: dict[str, dict] = {}
active_users: set[int] = set()


def verify_init_data(init_data: str) -> dict:
    """Verify Telegram Mini App initData using the bot token."""
    if not BOT_TOKEN or not init_data or len(init_data) > 10_000:
        raise web.HTTPUnauthorized(text="Нет данных авторизации Telegram")
    values = dict(parse_qsl(init_data, keep_blank_values=True))
    received_hash = values.pop("hash", None)
    if not received_hash:
        raise web.HTTPUnauthorized(text="Некорректные данные Telegram")
    auth_date = int(values.get("auth_date", "0") or 0)
    if not auth_date or abs(time.time() - auth_date) > 86_400:
        raise web.HTTPUnauthorized(text="Сессия Telegram устарела. Закройте и снова откройте приложение.")
    data_check = "\n".join(f"{k}={v}" for k, v in sorted(values.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calculated = hmac.new(secret_key, data_check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calculated, received_hash):
        raise web.HTTPUnauthorized(text="Не удалось подтвердить пользователя Telegram")
    try:
        user = json.loads(values["user"])
        user_id = int(user["id"])
    except (KeyError, ValueError, TypeError, json.JSONDecodeError):
        raise web.HTTPUnauthorized(text="Не удалось определить пользователя Telegram")
    return {"id": user_id, "user": user}


def request_user(request: web.Request) -> dict:
    return verify_init_data(request.headers.get("X-Telegram-Init-Data", ""))


def normalize_target(raw: str) -> str:
    raw = raw.strip()
    if not raw or len(raw) > 253:
        raise ValueError("Укажите домен, например example.ru")
    candidate = raw if "://" in raw else "https://" + raw
    parsed = urlsplit(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Нужен корректный домен или ссылка на сайт")
    if parsed.username or parsed.password or parsed.port:
        raise ValueError("Ссылки с логином, паролем или нестандартным портом не поддерживаются")
    host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if host in ("localhost",) or "." not in host or len(host) > 253:
        raise ValueError("Укажите публичный домен, например example.ru")
    if re.fullmatch(r"[0-9.]+", host):
        raise ValueError("Укажите доменное имя, а не IP-адрес")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})", host):
        raise ValueError("Проверьте написание домена")
    return host


async def run_scan(job_id: str, target: str, user_id: int) -> None:
    job = jobs[job_id]
    workdir = JOBS_DIR / job_id
    workdir.mkdir(parents=True, exist_ok=True)
    json_path = workdir / "report.json"
    html_path = workdir / "report.html"
    command = [
        sys.executable, "-m", "suveren", "scan", target,
        "--profile", "standard",
        "--json", str(json_path),
        "--output", str(html_path),
        "--no-open",
    ]
    job["status"] = "running"
    job["message"] = "Проверяем DNS, почту, безопасность и соответствие требованиям…"
    try:
        def execute():
            return __import__("subprocess").run(
                command, cwd=workdir, capture_output=True, text=True,
                timeout=600, check=False,
            )
        result = await asyncio.to_thread(execute)
        if result.returncode not in (0, 3, 4, 6) or not html_path.exists():
            details = (result.stderr or result.stdout or "Не удалось сформировать отчёт")[-1200:]
            raise RuntimeError(details)
        job.update(status="done", message="Проверка завершена", report=str(html_path))
        log.info("Scan %s for %s completed", job_id, target)
        if bot:
            try:
                await bot.send_message(user_id, f"✅ Проверка {html.escape(target)} завершена.")
                await bot.send_document(user_id, FSInputFile(html_path, filename=f"suveren-{target}.html"))
            except Exception:
                log.exception("Could not send report to Telegram user %s", user_id)
    except Exception as exc:
        log.exception("Scan %s failed", job_id)
        job.update(status="error", message=f"Ошибка проверки: {str(exc)[:900]}")
        if bot:
            try:
                await bot.send_message(user_id, f"Не удалось проверить {html.escape(target)}.\n{html.escape(str(exc)[:700])}")
            except Exception:
                log.exception("Could not notify Telegram user %s", user_id)
    finally:
        active_users.discard(user_id)


async def create_job(target: str, user_id: int) -> str:
    if user_id in active_users:
        raise ValueError("У вас уже выполняется проверка. Дождитесь её завершения.")
    job_id = uuid.uuid4().hex
    jobs[job_id] = {
        "id": job_id, "target": target, "user_id": user_id,
        "status": "queued", "message": "Проверка поставлена в очередь",
        "created_at": int(time.time()),
    }
    active_users.add(user_id)
    asyncio.create_task(run_scan(job_id, target, user_id))
    return job_id


def webapp_keyboard():
    if not WEBAPP_URL:
        return None
    return ReplyKeyboardMarkup(
        keyboard=[[KeyboardButton(text="🔎 Открыть Suveren", web_app=WebAppInfo(url=WEBAPP_URL))]],
        resize_keyboard=True,
    )


@dp.message(CommandStart())
async def start(message: Message):
    await message.answer(
        "🛡 <b>Suveren</b> — проверка сайта на зависимости от иностранных сервисов, "
        "152-ФЗ, блокировки, защиту почты и базовую безопасность.\n\n"
        "Нажмите кнопку ниже или отправьте домен командой:\n"
        "<code>/scan example.ru</code>",
        reply_markup=webapp_keyboard(),
    )


@dp.message(Command("help"))
async def help_command(message: Message):
    await message.answer(
        "Команды:\n"
        "/start — открыть меню\n"
        "/scan example.ru — проверить сайт\n"
        "/help — помощь",
        reply_markup=webapp_keyboard(),
    )


PENDING_TTL = 600
pending_scans: dict[str, dict] = {}
DOMAIN_RE = re.compile(r"(?:https?://)?[^\s<>\"']+\.[^\s<>\"']+", re.IGNORECASE)


async def ask_confirmation(message: Message, raw: str) -> None:
    try:
        target = normalize_target(raw)
    except ValueError as exc:
        await message.answer(f"{html.escape(str(exc))}\nОтправьте ссылку на сайт, например <code>example.ru</code>.")
        return
    if message.from_user.id in active_users:
        await message.answer("У вас уже выполняется проверка. Дождитесь её завершения.")
        return
    now = time.time()
    for key in [k for k, v in pending_scans.items() if now - v["created"] > PENDING_TTL]:
        pending_scans.pop(key, None)
    key = uuid.uuid4().hex[:12]
    try:
        shown = urlsplit(raw if "://" in raw else "https://" + raw).hostname or target
    except ValueError:
        shown = target
    pending_scans[key] = {"target": target, "shown": shown, "user_id": message.from_user.id, "created": now}
    keyboard = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="Да", callback_data=f"scan_yes:{key}"),
        InlineKeyboardButton(text="Нет", callback_data=f"scan_no:{key}"),
    ]])
    await message.answer(
        f"Проверьте написание домена: <b>{html.escape(shown)}</b>.\n"
        "Верно ли указан сайт? Запустить проверку?",
        reply_markup=keyboard,
    )


@dp.message(Command("scan"))
async def scan_command(message: Message):
    parts = (message.text or "").split(maxsplit=1)
    if len(parts) != 2:
        await message.answer("Отправьте ссылку на сайт, например <code>example.ru</code>.")
        return
    await ask_confirmation(message, parts[1])


@dp.callback_query(F.data.startswith("scan_"))
async def scan_confirm(callback: CallbackQuery):
    action, _, key = (callback.data or "").partition(":")
    item = pending_scans.get(key)
    if not item or item["user_id"] != callback.from_user.id:
        await callback.answer("Запрос устарел. Отправьте ссылку снова.", show_alert=True)
        return
    pending_scans.pop(key, None)
    if action == "scan_no" or not callback.message:
        if callback.message:
            await callback.message.edit_text("Проверка отменена. Отправьте другую ссылку, когда будете готовы.")
        await callback.answer()
        return
    try:
        await create_job(item["target"], callback.from_user.id)
    except ValueError as exc:
        await callback.message.edit_text(html.escape(str(exc)))
        await callback.answer()
        return
    await callback.message.edit_text(
        f"🔎 Начал проверку <b>{html.escape(item['target'])}</b>.\n"
        "Обычно это занимает 1–2 минуты. Отчёт пришлю сюда."
    )
    await callback.answer()


@dp.message(F.web_app_data)
async def miniapp_data(message: Message):
    # Fallback for Mini Apps launched from a reply-keyboard button.
    try:
        data = json.loads(message.web_app_data.data)
        target = normalize_target(str(data.get("target", "")))
        await create_job(target, message.from_user.id)
        await message.answer(f"🔎 Начал проверку {html.escape(target)}. Отчёт пришлю сюда.")
    except (ValueError, json.JSONDecodeError) as exc:
        await message.answer(f"Не удалось запустить проверку: {html.escape(str(exc))}")


@dp.message(F.text)
async def plain_text(message: Message):
    text = message.text or ""
    if text.startswith("/"):
        return
    match = DOMAIN_RE.search(text)
    if not match:
        await message.answer("Отправьте ссылку на сайт, например <code>example.ru</code>.")
        return
    await ask_confirmation(message, match.group(0))


async def index(request: web.Request):
    return web.FileResponse(Path(__file__).parent / "public" / "index.html")


async def health(request: web.Request):
    return web.json_response({"ok": True, "service": "suveren"})


async def style(request: web.Request):
    return web.FileResponse(Path(__file__).parent / "public" / "style.css")


async def script(request: web.Request):
    return web.FileResponse(Path(__file__).parent / "public" / "app.js")


async def api_create_scan(request: web.Request):
    auth = request_user(request)
    try:
        payload = await request.json()
        target = normalize_target(str(payload.get("target", "")))
        job_id = await create_job(target, auth["id"])
    except ValueError as exc:
        raise web.HTTPBadRequest(text=str(exc))
    except (json.JSONDecodeError, AttributeError):
        raise web.HTTPBadRequest(text="Некорректный запрос")
    return web.json_response({"id": job_id, "status": "queued"})


async def api_scan_status(request: web.Request):
    auth = request_user(request)
    job = jobs.get(request.match_info["job_id"])
    if not job or job["user_id"] != auth["id"]:
        raise web.HTTPNotFound(text="Проверка не найдена")
    return web.json_response({
        "id": job["id"], "target": job["target"], "status": job["status"],
        "message": job["message"], "created_at": job["created_at"],
        "has_report": job["status"] == "done",
    })


async def api_report(request: web.Request):
    auth = request_user(request)
    job = jobs.get(request.match_info["job_id"])
    if not job or job["user_id"] != auth["id"] or job["status"] != "done":
        raise web.HTTPNotFound(text="Отчёт не найден")
    return web.FileResponse(Path(job["report"]), headers={
        "Content-Type": "text/html; charset=utf-8",
        "Content-Disposition": 'attachment; filename="suveren-report.html"',
    })


async def on_startup(app: web.Application):
    if bot:
        # Сбой Telegram (неверный токен, сеть) не должен валить весь веб-сервер.
        if WEBAPP_URL.startswith("https://"):
            try:
                await bot.set_chat_menu_button(
                    menu_button=MenuButtonWebApp(text="Suveren", web_app=WebAppInfo(url=WEBAPP_URL))
                )
            except Exception as exc:
                log.warning("Не удалось установить кнопку меню: %s", exc)
        app["polling_task"] = asyncio.create_task(dp.start_polling(bot))


async def on_cleanup(app: web.Application):
    task = app.get("polling_task")
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    if bot:
        await bot.session.close()


def make_app():
    app = web.Application(client_max_size=32 * 1024)
    app.router.add_get("/", index)
    app.router.add_get("/style.css", style)
    app.router.add_get("/app.js", script)
    app.router.add_get("/health", health)
    app.router.add_post("/api/scans", api_create_scan)
    app.router.add_get("/api/scans/{job_id}", api_scan_status)
    app.router.add_get("/api/reports/{job_id}", api_report)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


if __name__ == "__main__":
    if not BOT_TOKEN:
        raise SystemExit("Set BOT_TOKEN in Bothost environment variables")
    if not WEBAPP_URL:
        log.error("WEBAPP_URL пустой: кнопки Mini App не появятся. Задайте переменную в Bothost.")
    if not WEBAPP_URL.startswith("https://"):
        log.warning("WEBAPP_URL is not set to HTTPS; Mini App button will not be available")
    web.run_app(make_app(), host="0.0.0.0", port=PORT)
