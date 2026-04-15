# CyberShield — Система защиты сети
## Дипломный проект

### Запуск:

1. Установить зависимости:
   pip install -r requirements.txt

2. Запустить сервер:
   uvicorn main:app --reload --port 8001

3. Открыть в браузере:
   http://127.0.0.1:8001

### Структура:
CyberShield/
├── main.py          — сервер FastAPI
├── detector.py      — алгоритм защиты
├── logger.py        — логирование
├── requirements.txt
├── templates/
│   └── index.html   — панель мониторинга
├── static/
│   ├── css/style.css
│   └── js/app.js
└── logs/            — журнал запросов
