import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

import auth
from app.container import container
from app.services.exceptions import ServiceError
from routers import attachments, incidents, ops, telegram

logger = logging.getLogger(__name__)


def _poll_telegram_once(offset: int | None) -> int | None:
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return offset
    service = container.telegram_service
    adapter = service.telegram_adapter
    if adapter is None or adapter._transport is not None:
        return offset
    settings, _ = service._effective_settings()
    if not settings.enabled or not settings.bot_token:
        return offset
    res = adapter.get_updates(offset=offset, bot_token=settings.bot_token)
    if not res.get("ok"):
        return offset
    updates = res.get("result") or []
    for upd in updates:
        service.handle_update(upd)
    if updates:
        return max((int(u["update_id"]) for u in updates if "update_id" in u), default=-1) + 1
    return offset


async def _telegram_polling_loop() -> None:
    offset: int | None = None
    while True:
        try:
            offset = await asyncio.to_thread(_poll_telegram_once, offset)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Telegram polling iteration failed")
        await asyncio.sleep(2)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    container.init_db()
    poll_task = asyncio.create_task(_telegram_polling_loop())
    try:
        yield
    finally:
        poll_task.cancel()
        await asyncio.gather(poll_task, return_exceptions=True)


app = FastAPI(title="ИС учета и реагирования на инциденты ИБ", lifespan=lifespan)


@app.exception_handler(ServiceError)
async def service_error_handler(_request: Request, exc: ServiceError) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


app.include_router(auth.router)
app.include_router(incidents.router)
app.include_router(ops.router)
app.include_router(telegram.router)
app.include_router(attachments.router)
