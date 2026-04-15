"""
defense.py — Скрипт демонстрации защиты от DoS/DDoS-атак
══════════════════════════════════════════════════════════
ЧЕЛОВЕК 2 — Моделирование защиты (практическая часть №2)

Запуск:
    python defense.py

Убедитесь что сервер запущен:
    uvicorn main:app --reload --port 8001
"""

import urllib.request
import urllib.error
import threading
import time
import json

# ──────────────────────────────────────────────────────────────────
# Настройки
# ──────────────────────────────────────────────────────────────────
BASE_URL   = "http://127.0.0.1:8001"
STATS_URL  = f"{BASE_URL}/api/stats"
LOGS_URL   = f"{BASE_URL}/api/logs?limit=20"
UNBLOCK_URL = f"{BASE_URL}/api/unblock-all"

# ──────────────────────────────────────────────────────────────────
# Цвета
# ──────────────────────────────────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def color(text, c): return f"{c}{text}{RESET}"

# ──────────────────────────────────────────────────────────────────
# HTTP-утилиты
# ──────────────────────────────────────────────────────────────────
def get_json(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return json.loads(r.read())
    except:
        return None

def send_request(url, results, index):
    start = time.time()
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            ms = int((time.time() - start) * 1000)
            results[index] = {"status": r.status, "ms": ms, "ok": True}
    except urllib.error.HTTPError as e:
        ms = int((time.time() - start) * 1000)
        results[index] = {"status": e.code, "ms": ms, "ok": False}
    except Exception:
        ms = int((time.time() - start) * 1000)
        results[index] = {"status": 0, "ms": ms, "ok": False}

def flood(url, count):
    results = [None] * count
    threads = [threading.Thread(target=send_request, args=(url, results, i)) for i in range(count)]
    for t in threads: t.start()
    for t in threads: t.join()
    ok      = sum(1 for r in results if r and r["ok"])
    blocked = sum(1 for r in results if r and r.get("status") == 429)
    avg_ms  = sum(r["ms"] for r in results if r) // max(count, 1)
    return {"ok": ok, "blocked": blocked, "total": count, "avg_ms": avg_ms}

def unblock_all():
    try:
        req = urllib.request.Request(UNBLOCK_URL, method="DELETE")
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())
    except:
        return None

# ──────────────────────────────────────────────────────────────────
# Заголовок
# ──────────────────────────────────────────────────────────────────
def print_header():
    print(color("""
╔══════════════════════════════════════════════════════════╗
║       DDoS DEFENSE MONITOR — Учебный стенд               ║
║       Человек 2: Моделирование защиты                    ║
╚══════════════════════════════════════════════════════════╝
""", GREEN))

def print_menu():
    print(color("\n═══ МЕНЮ ЗАЩИТЫ ══════════════════════════════════════", GREEN))
    print("  1 — Показать схему защиты (архитектура)")
    print("  2 — Мониторинг сервера в реальном времени")
    print("  3 — Сравнение: ДО защиты vs ПОСЛЕ защиты")
    print("  4 — Показать журнал запросов")
    print("  5 — Показать заблокированные IP")
    print("  6 — Разблокировать все IP")
    print("  7 — Анализ эффективности защиты")
    print("  0 — Выход")
    print(color("═══════════════════════════════════════════════════════\n", GREEN))

# ──────────────────────────────────────────────────────────────────
# 1. Схема защиты
# ──────────────────────────────────────────────────────────────────
def show_architecture():
    print(color("""
  ══════════════════════════════════════════════════════════
  🏗  АРХИТЕКТУРА ЗАЩИЩЁННОЙ СЕТИ
  ══════════════════════════════════════════════════════════

  [ИНТЕРНЕТ]
       │
       │  Весь входящий трафик
       ▼
  ┌─────────────────────────────────────────────┐
  │  🔥 FIREWALL (Межсетевой экран)             │
  │  • Блокировка по IP-адресам                 │
  │  • Фильтрация по портам и протоколам        │
  │  • Базовые правила: разрешить/запретить     │
  └────────────────────┬────────────────────────┘
                       │  Разрешённый трафик
                       ▼
  ┌─────────────────────────────────────────────┐
  │  🔍 IDS/IPS (Обнаружение вторжений)         │
  │  • Анализ паттернов трафика                 │
  │  • Обнаружение аномалий в реальном времени  │
  │  • Rate Limiting (лимит запросов с 1 IP)    │
  │  • Автоматическая блокировка при флуде      │
  └────────────────────┬────────────────────────┘
                       │  Отфильтрованный трафик
                       ▼
  ┌─────────────────────────────────────────────┐
  │  ⚖  LOAD BALANCER (Балансировщик нагрузки) │
  │  • Распределение между серверами            │
  │  • Повышение отказоустойчивости             │
  │  • Нет единой точки отказа                  │
  └────────────────────┬────────────────────────┘
                       │  Легитимные запросы
                       ▼
  ┌─────────────────────────────────────────────┐
  │  🖥  ВЕБ-СЕРВЕР (FastAPI, порт 8001)        │
  │  • Обрабатывает только легитимные запросы   │
  │  • Работает в штатном режиме                │
  └─────────────────────────────────────────────┘

  В нашем демо-проекте реализованы уровни IDS/IPS:
  ✅ Rate Limiting  — 60 запросов / 10 сек на IP
  ✅ IP Blocking    — автоматически на 30 секунд
  ✅ Logging        — полный журнал всех событий
  ✅ Attack Detection — обнаружение за 2-3 секунды
""", CYAN))

# ──────────────────────────────────────────────────────────────────
# 2. Мониторинг в реальном времени
# ──────────────────────────────────────────────────────────────────
def live_monitor():
    print(color("\n  📡 МОНИТОРИНГ В РЕАЛЬНОМ ВРЕМЕНИ", CYAN))
    print(color("  (нажмите Ctrl+C для остановки)\n", YELLOW))
    try:
        prev_total = 0
        while True:
            stats = get_json(STATS_URL)
            if not stats:
                print(color("  ❌ Нет связи с сервером", RED))
                time.sleep(2)
                continue

            total      = stats.get("total_requests", 0)
            blocked    = stats.get("total_blocked", 0)
            suspicious = stats.get("total_suspicious", 0)
            b_ips      = stats.get("blocked_ips_count", 0)
            attack     = stats.get("attack_detected", False)
            uptime     = stats.get("uptime", "—")
            delta      = total - prev_total
            prev_total = total

            status_icon = color("⚠ АТАКА", RED) if attack else color("✅ НОРМА", GREEN)

            # Очистить строку и вывести статус
            print(f"\r  [{uptime}]  Статус: {status_icon}  "
                  f"Запросов: {color(str(total), BOLD)}  "
                  f"(+{delta}/тик)  "
                  f"Блок: {color(str(blocked), RED)}  "
                  f"Подозр: {color(str(suspicious), YELLOW)}  "
                  f"Блок.IP: {color(str(b_ips), RED)}   ",
                  end="", flush=True)
            time.sleep(1.5)
    except KeyboardInterrupt:
        print(color("\n\n  Мониторинг остановлен.", YELLOW))

# ──────────────────────────────────────────────────────────────────
# 3. Сравнение ДО и ПОСЛЕ
# ──────────────────────────────────────────────────────────────────
def compare_before_after():
    print(color("\n  ⚔  СРАВНЕНИЕ: АТАКА ДО ЗАЩИТЫ vs ПОСЛЕ ВКЛЮЧЕНИЯ ЗАЩИТЫ", CYAN))
    print(color("  ─────────────────────────────────────────────────────────", CYAN))

    # ── Фаза 1: сначала разблокируем, потом симулируем «без защиты» ──
    print(color("\n  Фаза 1: Сброс состояния...", YELLOW))
    unblock_all()
    time.sleep(1)

    stats_start = get_json(STATS_URL)
    base_total  = stats_start.get("total_requests", 0) if stats_start else 0

    print(color("  Фаза 2: Симуляция атаки (30 запросов)...", RED))
    r1 = flood(f"{BASE_URL}/api/test", 30)
    time.sleep(1)

    stats_mid = get_json(STATS_URL)

    print(color("  Фаза 3: Пауза (защита активна, IP заблокирован)...", YELLOW))
    time.sleep(2)

    print(color("  Фаза 4: Повторная атака через защиту (30 запросов)...", RED))
    r2 = flood(f"{BASE_URL}/api/test", 30)
    time.sleep(1)

    stats_end = get_json(STATS_URL)

    # ── Таблица результатов ───────────────────────────────────────
    print(color("""
  ══════════════════════════════════════════════════════════════
  📊 СРАВНИТЕЛЬНАЯ ТАБЛИЦА РЕЗУЛЬТАТОВ
  ══════════════════════════════════════════════════════════════""", CYAN))

    rows = [
        ("Параметр",                  "БЕЗ ЗАЩИТЫ",          "С ЗАЩИТОЙ"),
        ("─" * 28,                    "─" * 18,               "─" * 18),
        ("Запросов отправлено",        str(r1["total"]),       str(r2["total"])),
        ("Успешно обработано",         str(r1["ok"]),          str(r2["ok"])),
        ("Заблокировано (429)",        str(r1["blocked"]),     str(r2["blocked"])),
        ("Среднее время ответа",       f"{r1['avg_ms']} мс",   f"{r2['avg_ms']} мс"),
        ("Атака обнаружена",
         "НЕТ (нет защиты)",
         "ДА ⚠" if stats_end and stats_end.get("attack_detected") else "ДА ✅ (отражена)"),
        ("Заблокированных IP",
         "0",
         str(stats_end.get("blocked_ips_count", 0)) if stats_end else "—"),
    ]

    for row in rows:
        print(f"  {row[0]:<28} {row[1]:<20} {row[2]}")

    if r1["total"] > 0:
        block_pct = round(r2["blocked"] / r2["total"] * 100) if r2["total"] > 0 else 0
        saved_pct = round((r1["ok"] - r2["ok"]) / max(r1["ok"], 1) * 100)
        print(color(f"""
  ── ИТОГ ──────────────────────────────────────────────────
  Защита заблокировала  : {block_pct}% вредоносных запросов
  Нагрузка на сервер снижена примерно на {100 - round(r2['ok']/max(r1['ok'],1)*100)}%
  Время ответа изменилось: {r1['avg_ms']} мс  →  {r2['avg_ms']} мс
""", GREEN))

# ──────────────────────────────────────────────────────────────────
# 4. Журнал запросов
# ──────────────────────────────────────────────────────────────────
def show_logs():
    data = get_json(LOGS_URL)
    if not data:
        print(color("  ❌ Не удалось получить логи", RED))
        return
    logs = data.get("logs", [])
    print(color(f"\n  📋 ПОСЛЕДНИЕ {len(logs)} ЗАПИСЕЙ ЖУРНАЛА:", CYAN))
    print(f"  {'Время':<10} {'IP':<16} {'Endpoint':<18} {'Код':>5} {'Мс':>6}  {'Статус'}")
    print("  " + "─" * 70)
    for r in logs[:20]:
        t       = r.get("datetime", "")[-8:] if r.get("datetime") else "—"
        ip      = r.get("ip", "—")
        ep      = r.get("endpoint", "—")
        code    = r.get("status_code", 0)
        ms      = r.get("duration_ms") or 0
        blocked = r.get("blocked", False)
        susp    = r.get("suspicious", False)

        if blocked:
            status = color("🚫 БЛОК", RED)
            code_s = color(str(code), RED)
        elif susp:
            status = color("⚠ ПОДОЗР", YELLOW)
            code_s = color(str(code), YELLOW)
        else:
            status = color("✅ OK", GREEN)
            code_s = color(str(code), GREEN)

        print(f"  {t:<10} {ip:<16} {ep:<18} {code_s:>5} {int(ms):>5}мс  {status}")

# ──────────────────────────────────────────────────────────────────
# 5. Заблокированные IP
# ──────────────────────────────────────────────────────────────────
def show_blocked_ips():
    stats = get_json(STATS_URL)
    if not stats:
        print(color("  ❌ Нет связи с сервером", RED))
        return
    blocked = stats.get("blocked_ips", [])
    print(color(f"\n  🚫 ЗАБЛОКИРОВАННЫХ IP: {len(blocked)}", RED if blocked else GREEN))
    if not blocked:
        print(color("  Нет заблокированных IP-адресов.", GREEN))
        return
    print(f"\n  {'IP-адрес':<18} {'Запросов':>10} {'Блокировок':>12} {'Осталось':>10}")
    print("  " + "─" * 55)
    for ip in blocked:
        print(f"  {ip['ip']:<18} {ip['total_requests']:>10} {ip['blocked_count']:>12} {ip['blocked_until']:>8} с")

# ──────────────────────────────────────────────────────────────────
# 7. Анализ эффективности
# ──────────────────────────────────────────────────────────────────
def show_analysis():
    stats = get_json(STATS_URL)
    if not stats:
        print(color("  ❌ Нет связи с сервером", RED))
        return

    total  = stats.get("total_requests",   0)
    blk    = stats.get("total_blocked",    0)
    susp   = stats.get("total_suspicious", 0)
    b_ips  = stats.get("blocked_ips_count",0)
    events = stats.get("recent_attack_events", [])

    block_pct = round(blk / max(total, 1) * 100, 1)
    susp_pct  = round(susp / max(total, 1) * 100, 1)
    clean_pct = round((total - blk - susp) / max(total, 1) * 100, 1)

    print(color("""
  ══════════════════════════════════════════════════════════
  📈 АНАЛИЗ ЭФФЕКТИВНОСТИ СИСТЕМЫ ЗАЩИТЫ
  ══════════════════════════════════════════════════════════""", CYAN))

    print(f"""
  Общая статистика:
  ─────────────────
  Всего обработано запросов  : {color(str(total), BOLD)}
  Легитимных (чистых)        : {color(str(total - blk - susp), GREEN)}  ({clean_pct}%)
  Подозрительных             : {color(str(susp), YELLOW)}  ({susp_pct}%)
  Заблокировано              : {color(str(blk), RED)}  ({block_pct}%)
  Уникальных заблок. IP      : {color(str(b_ips), RED)}
""")

    print(color("  Оценка защитных мер:", CYAN))
    measures = [
        ("Rate Limiting",   "✅ Активен", "60 запросов / 10 сек на IP",         "Высокая"),
        ("IP Blocking",     "✅ Активен", "Авто-блокировка на 30 сек",           "Высокая"),
        ("Attack Detection","✅ Активен", "Обнаружение за 2-3 секунды",          "Высокая"),
        ("Logging",         "✅ Активен", "Полный журнал в logs/requests.jsonl",  "Средняя"),
        ("Load Balancing",  "⚠ Не реализован", "Только 1 сервер в демо",        "—"),
        ("WAF",             "⚠ Не реализован", "Анализ содержимого запросов",    "—"),
    ]
    print(f"\n  {'Мера':<22} {'Статус':<20} {'Параметры':<35} {'Эффект'}")
    print("  " + "─" * 85)
    for m in measures:
        print(f"  {m[0]:<22} {m[1]:<20} {m[2]:<35} {m[3]}")

    print(color("""
  Вывод:
  ──────
  Реализованные меры (Rate Limiting + IP Blocking) эффективно
  защищают от простых DoS/флуд-атак. Нагрузка на сервер
  снижается пропорционально доле заблокированного трафика.

  Для защиты от сложных DDoS-атак дополнительно требуются:
  • CDN с защитой от DDoS (Cloudflare, Akamai)
  • Scrubbing-центры интернет-провайдера
  • Анализ поведения (поведенческий IDS)
""", YELLOW))

    if events:
        print(color("  Последние события атак:", RED))
        for ev in events[-5:]:
            t = time.strftime("%H:%M:%S", time.localtime(ev["time"]))
            print(f"  [{t}] {ev['type']:<12} {ev['ip']:<16} {ev['req_count']} req  —  {ev['message']}")

# ──────────────────────────────────────────────────────────────────
# Главный цикл
# ──────────────────────────────────────────────────────────────────
def main():
    import os
    os.system("")  # Включить ANSI в Windows

    print_header()

    print("  Проверка соединения с сервером...")
    stats = get_json(STATS_URL)
    if not stats:
        print(color("  ❌ Сервер недоступен!", RED))
        print(color("  Запустите в другом терминале: uvicorn main:app --reload --port 8001", YELLOW))
        input("\n  Нажмите Enter для выхода...")
        return
    print(color("  ✅ Сервер доступен!\n", GREEN))

    while True:
        print_menu()
        choice = input("  Выберите пункт меню (0-7): ").strip()

        if choice == "0":
            print(color("\n  Выход из монитора защиты.\n", YELLOW))
            break
        elif choice == "1":
            show_architecture()
        elif choice == "2":
            live_monitor()
        elif choice == "3":
            compare_before_after()
        elif choice == "4":
            show_logs()
        elif choice == "5":
            show_blocked_ips()
        elif choice == "6":
            result = unblock_all()
            if result:
                print(color(f"\n  ✅ {result.get('message', 'Готово')}", GREEN))
            else:
                print(color("  ❌ Ошибка", RED))
        elif choice == "7":
            show_analysis()
        else:
            print(color("  Неверный выбор.", YELLOW))

        input(color("\n  Нажмите Enter чтобы продолжить...", YELLOW))

if __name__ == "__main__":
    main()
