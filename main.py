import time
import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from detector import DDoSDetector
from logger import RequestLogger

detector   = DDoSDetector()
logger     = RequestLogger()
START_TIME = time.time()

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("\n" + "=" * 55)
    print("  ██████╗██╗   ██╗██████╗ ███████╗██████╗ ")
    print("  ██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗")
    print("  ██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝")
    print("  ██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗")
    print("  ╚██████╗   ██║   ██████╔╝███████╗██║  ██║")
    print("   ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝")
    print("  ╔═══════════════════════════════════════╗")
    print("  ║  CyberShield — Система защиты сети    ║")
    print("  ║  Дипломный проект                     ║")
    print("  ╠═══════════════════════════════════════╣")
    print("  ║  Панель:  http://127.0.0.1:8001/      ║")
    print("  ╚═══════════════════════════════════════╝")
    print("=" * 55 + "\n")
    yield

app = FastAPI(title="CyberShield", lifespan=lifespan)
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

@app.middleware("http")
async def ddos_protection_middleware(request: Request, call_next):
    start = time.time()
    forwarded_for = request.headers.get("X-Forwarded-For")
    client_ip = forwarded_for.split(",")[0].strip() if forwarded_for \
                else (request.client.host if request.client else "unknown")
    endpoint = request.url.path

    EXCLUDED = ("/static", "/api/stats", "/api/logs", "/docs", "/openapi.json")
    if endpoint == "/" or endpoint.startswith(EXCLUDED):
        return await call_next(request)

    check = detector.check_request(client_ip)

    if not check["allowed"]:
        duration_ms = (time.time() - start) * 1000
        logger.log(ip=client_ip, method=request.method, endpoint=endpoint,
                   status_code=429, suspicious=True, blocked=True,
                   message=check["message"], duration_ms=duration_ms)
        return JSONResponse(status_code=429, content={
            "error": "Too Many Requests",
            "message": check["message"],
            "retry_after": "30s"
        })

    response: Response = await call_next(request)
    duration_ms = (time.time() - start) * 1000
    logger.log(ip=client_ip, method=request.method, endpoint=endpoint,
               status_code=response.status_code, suspicious=check["suspicious"],
               blocked=False, message=check["message"], duration_ms=duration_ms)
    return response


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

@app.get("/api/test")
async def api_test(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    ip_stats  = detector.get_ip_stats(client_ip)
    return {"status": "ok", "message": "Сервер работает нормально",
            "your_ip": client_ip, "your_requests": ip_stats.get("current_window", 0)}

@app.get("/api/heavy")
async def api_heavy():
    await asyncio.sleep(0.5)
    return {"status": "completed", "message": "Тяжёлая операция выполнена", "delay": "500ms"}

@app.get("/api/stats")
async def api_stats():
    uptime_s = int(time.time() - START_TIME)
    hours, remainder = divmod(uptime_s, 3600)
    minutes, seconds = divmod(remainder, 60)
    return {
        "uptime":   f"{hours:02d}:{minutes:02d}:{seconds:02d}",
        "uptime_s": uptime_s,
        "server":   "online",
        **logger.get_summary(),
        **detector.get_stats(),
    }

@app.get("/api/logs")
async def api_logs(limit: int = 50):
    return {"logs": logger.get_recent(limit), "limit": limit}

@app.delete("/api/unblock-all")
async def api_unblock_all():
    count = 0
    for stats in detector._stats.values():
        if stats.blocked_until:
            stats.blocked_until = 0.0
            count += 1
    detector.attack_events.clear()
    return {"status": "ok", "message": f"Разблокировано IP: {count}"}

@app.get("/admin")
@app.get("/login")
@app.get("/wp-admin")
async def honeypot_trap(request: Request):
    client_ip = request.client.host if request.client else "unknown"
    stats = detector._stats[client_ip]
    stats.blocked_until = time.time() + 30
    stats.blocked_count += 1
    detector.total_blocked_requests += 1
    detector.attack_events.append({
        "time": time.time(), "ip": client_ip, "req_count": 1,
        "type": "HONEYPOT",
        "message": f"🍯 Honeypot! IP {client_ip} обратился к {request.url.path}"
    })
    logger.log(ip=client_ip, method=request.method, endpoint=request.url.path,
               status_code=403, suspicious=True, blocked=True,
               message="Honeypot triggered")
    return JSONResponse(status_code=403, content={"error": "Forbidden"})
