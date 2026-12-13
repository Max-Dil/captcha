# CAPTCHA System API

Система капчи с REST API для интеграции в ваши проекты. Ответ капчи никогда не передаётся клиенту — он рендерится в PNG-изображение на сервере и хранится только в виде HMAC-хеша. Дополнительно сервер проводит поведенческий анализ: боты, даже решившие капчу верно, отклоняются по аномальному поведению.

## Особенности

- PNG-капча, генерируемая на сервере (искажения, шум, повороты символов)
- Proof-of-Work: каждая попытка verify требует CPU-работы — массовые атаки невыгодны
- Поведенческий анализ: траектория мыши, динамика ввода, время решения, паттерны по IP
- Ответ хранится только как HMAC-SHA256 хеш — утечка JSON не раскрывает ответ
- HMAC-подписи токенов — защита от подделки запросов
- Криптографически безопасная генерация через /dev/urandom
- Rate limiting для защиты от спама и DDoS
- Временные ограничения на токены (TTL)
- Ограничение попыток ввода
- Автоматическая очистка истекших сессий
- CORS поддержка для интеграции с фронтендом
- Встраиваемый клиентский модуль (UMD) без навязанного UI — сайты сами строят интерфейс

## Запуск сервера

```bash
./start.sh
# или
./lunet main.lua
```

Сервер запустится на `http://0.0.0.0:8090`

## Схема работы

```
Браузер                          CAPTCHA API                Ваш бекенд
   |                                  |                          |
   |-- GET /challenge --------------->|                          |
   |<-- token + PNG (data URI) + pow + signature-|                |
   |                                  |                          |
   |-- майнинг PoW (Web Worker)       |                          |
   |                                  |                          |
   |-- POST /verify {answer+pow+events} ->|                      |
   |<-- access_signature -------------|                          |
   |                                  |                          |
   |-- запрос к вашему API --------------------------->|         |
   |                                  |      POST /validate -->|
   |                                  |<---- {success} --------|
   |                                  |      POST /invalidate->|
   |<-- результат --------------------|                          |
```

## API Endpoints

### 1. Получить новую капчу

```
GET /api/captcha/challenge
```

Ответ:
```json
{
  "success": true,
  "token": "9c2d177915a99399e501b4472f148856dd7...",
  "image": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg...",
  "image_type": "image/png",
  "expires_in": 120,
  "signature": "31f277b48a80af65369780cddd9729de...",
  "pow": {
    "salt": "a3f8c92e1b74d6f0e5c3a1b8d7f2e4c6...",
    "difficulty": 18,
    "algorithm": "sha256(salt + nonce)"
  }
}
```

- `token` — идентификатор сессии капчи
- `image` — PNG-изображение с искажёнными символами в формате data URI (`data:image/png;base64,...`), готово для `<img src>`
- `image_type` — MIME-тип изображения (`image/png`)
- `expires_in` — время жизни капчи в секундах
- `signature` — HMAC-подпись, обязательна при verify
- `pow` — задание proof-of-work: клиент обязан найти nonce до verify

Ответ никогда не содержит сам текст капчи.

### 2. Проверить ответ

```
POST /api/captcha/verify
Content-Type: application/json

{
  "token": "9c2d177915a99399e501b4472f148856dd7...",
  "answer": "ab3kp9",
  "signature": "31f277b48a80af65369780cddd9729de...",
  "pow": 470683,
  "events": {
    "mouse": [
      {"x": 10, "y": 10, "t": 0},
      {"x": 18, "y": 14, "t": 16},
      {"x": 32, "y": 22, "t": 33}
    ],
    "keys": [
      {"t": 3000},
      {"t": 3420},
      {"t": 3980}
    ],
    "meta": {
      "solve_time": 8500,
      "screen": { "w": 1920, "h": 1080 }
    }
  }
}
```

- `pow` — найденный nonce (обязателен, см. Proof-of-Work ниже)

Успешный ответ:
```json
{
  "success": true,
  "message": "captcha verified",
  "score": 83,
  "access_signature": "31f277b48a80af65369780cddd9729de..."
}
```

`access_signature` передаётся в ваш бекенд для проверки токена. `score` — итоговая оценка поведения (0–100).

Ошибки:
```json
{
  "success": false,
  "error": "incorrect answer"
}
```

Поведенческий анализ отклоняет автоматическое поведение даже при верном ответе:
```json
{
  "success": false,
  "error": "suspicious behavior",
  "score": 0
}
```

Неверная подпись или превышение попыток уничтожает сессию — потребуется новая капча. Регистр ответа не важен.

Лимиты на events: максимум 1000 точек мыши и 100 событий клавиатуры — превышение отклоняется с ошибкой `events overflow`.

## Proof-of-Work

Каждый verify требует вычислительной работы: клиент должен найти nonce, при котором `sha256(salt + nonce)` имеет не менее `difficulty` ведущих нулевых бит. Это делает каждую попытку прохождения платной по CPU — массовые атаки становятся экономически невыгодными.

### Как это работает

1. Challenge выдаёт `pow: {salt, difficulty}` — salt уникален для каждой сессии
2. Клиент перебирает nonce = 0, 1, 2, ... пока хеш `sha256(salt + nonce)` не начнётся с `difficulty` нулевых бит
3. Найденный nonce передаётся в поле `pow` при verify
4. Сервер проверяет хеш за одну операцию; при неудаче сессия уничтожается — потраченная работа бота теряется впустую

При difficulty 18 средняя работа — ~260 000 итераций: ~0.1 сек в браузере (Web Worker), ~0.3 сек на серверном Lua. Для человека это незаметно, для бота при миллионах попыток — сотни часов CPU.

### Клиентская реализация

```javascript
function checkHash(hex, difficulty) {
    const fullBytes = Math.floor(difficulty / 8);
    const prefix = '0'.repeat(2 * fullBytes);
    const rem = difficulty % 8;
    if (!hex.startsWith(prefix)) return false;
    if (rem > 0) {
        return parseInt(hex.substr(2 * fullBytes, 2), 16) < (1 << (8 - rem));
    }
    return true;
}

async function solvePow(salt, difficulty) {
    // лучше в Web Worker — не блокирует UI
    let nonce = 0;
    while (true) {
        const h = sha256Hex(salt + nonce);
        if (checkHash(h, difficulty)) return nonce;
        nonce++;
    }
}
```

Шаблон проверки: `2 * fullBytes` hex-символов «0» покрывают целые байты, остаточные биты (`rem`) проверяются сравнением следующего байта с `2^(8 - rem)`.

### Ключевое свойство

PoW проверяется **до** ответа и поведения, а любая ошибка (неверный ответ, подозрительное поведение, плохая подпись) уничтожает сессию вместе с решённым PoW. Боту нужно заново майнить на каждую попытку — скорость перебора ответов падает с сотен в секунду до единиц в минуту на ядро.

## Поведенческий анализ

Клиент пассивно собирает телеметрию и отправляет её вместе с verify. Сервер вычисляет оценку (старт — 75, порог прохождения — 60).

| Метрика | Детект бота | Штраф |
|---|---|---|
| Время решения < 1.2 сек | автоклик | −25 |
| Скорость мыши > 4 px/мс | скриптовое движение | −20 |
| Скорость мыши < 0.02 px/мс | подозрительно медленно | −5 |
| Ровная скорость (CV < 0.25) и прямая траектория | скриптовое движение | −14 |
| Только один из двух признаков ровного движения | линейный курсор | −8 |
| Интервалы клавиш механические (CV < 0.1) | автопечать | −15 |
| Интервал клавиш < 15 мс | машинная печать | −25 |
| 3 и более скачка курсора > 400px | телепорты | −10 |
| Точные интервалы запросов по IP | скриптовый пул | −25 |
| > 15 решений в минуту с IP | ферма | −15 |
| Нет ни мыши, ни клавиш | API-клиент | −40 |
| Нет времени решения | API-клиент | −15 |
| Меньше 2 нажатий клавиш | API-клиент | −15 |

Живое поведение даёт бонусы: вариативная скорость (+8), извилистая траектория (+8), естественная печать (+5), разумное время решения (+5). Отсутствие мыши и большое число mousemove (event flood) штрафа не дают.

### Сбор телеметрии на клиенте

Базовый клиент уже собирает всё автоматически. Минимальный код для своей формы:

```javascript
const telemetry = { mouse: [], keys: [], meta: {} };

document.addEventListener('mousemove', e => {
    if (telemetry.mouse.length < 1000)
        telemetry.mouse.push({ x: e.clientX, y: e.clientY, t: performance.now() });
});

inputElement.addEventListener('keydown', () => {
    if (telemetry.keys.length < 100)
        telemetry.keys.push({ t: performance.now() });
});

// при показе капчи:
challengeShownAt = performance.now();

// при отправке verify:
telemetry.meta.solve_time = performance.now() - challengeShownAt;
telemetry.meta.screen = { w: screen.width, h: screen.height };
```

### 3. Валидация токена

Используется вашим бекендом перед выполнением защищённого действия (регистрация, отправка формы и т.д.).

```
POST /api/captcha/validate
Content-Type: application/json

{
  "token": "9c2d177915a99399e501b4472f148856dd7...",
  "signature": "31f277b48a80af65369780cddd9729de..."
}
```

`signature` — это `access_signature`, полученный от клиента.

Ответ:
```json
{
  "success": true,
  "message": "token is valid",
  "signature": "31f277b48a80af65369780cddd9729de..."
}
```

### 4. Инвалидация токена

Вызывается вашим бекендом после выполнения защищённого действия — токен становится одноразовым.

```
POST /api/captcha/invalidate
Content-Type: application/json

{
  "token": "9c2d177915a99399e501b4472f148856dd7..."
}
```

Ответ:
```json
{
  "success": true,
  "message": "token invalidated"
}
```

### 5. Health Check

```
GET /api/health
```

Ответ:
```json
{
  "success": true,
  "status": "healthy",
  "time": 1793396555
}
```

## Встраиваемый клиентский модуль

`/captcha-client.js` — автономный UMD-модуль для встраивания на сторонние сайты. Модуль не рисует интерфейс — сайты делают UI сами, капча даёт только инструменты: challenge, телеметрию, verify и хуки событий.

Подключение (модуль также доступен как CommonJS/AMD):

```html
<script src="https://captcha.example.com/captcha-client.js"></script>
```

### Конструктор

```javascript
const captcha = new CaptchaClient({
    apiBase: 'https://captcha.example.com',  // базовый URL API (по умолчанию — текущий домен)
    maxMouse: 1000,      // лимит точек мыши
    maxKeys: 100,        // лимит событий клавиатуры
    autoTelemetry: true, // автоматический сбор мыши/клавиатуры
    timeout: 15000,      // таймаут запросов (мс)
    powTimeout: 60000    // таймаут решения proof-of-work (мс)
});
```

PoW решается автоматически в Web Worker (фолбэк — синхронный солвер с чанкингом). Клиенту делать ничего не нужно: `start()` возвращается после получения challenge, а nonce подставляется в verify сам. Прогресс виден через события `pow-start` / `pow-done`.

### Методы

| Метод | Описание |
|---|---|
| `start()` | Запросить challenge. Возвращает `Promise<{image, expiresIn, token}>` |
| `verify(answer)` | Проверить ответ с телеметрией. Возвращает `Promise<{token, accessSignature, score}>`. При ошибке rejection содержит `error`, `score` и `permanent` (нужен ли reset) |
| `reset()` | Сбросить сессию и запросить новую капчу (аналог `start()`) |
| `render(container)` | Вставить PNG-изображение в `<img>` внутри элемента (опционально — можно рендерить самому через `client.image`) |
| `attachInput(el)` | Подключить сбор динамики ввода к своему полю |
| `destroy()` | Снять все обработчики, освободить ресурсы |

### События

```javascript
captcha.on('challenge', data => {});   // {image, expiresIn, token, powDifficulty} — капча получена
captcha.on('pow-start', data => {});   // {difficulty} — начался майнинг PoW
captcha.on('pow-done', data => {});    // {nonce} — PoW решён
captcha.on('success', result => {});   // {token, accessSignature, score} — пройдена
captcha.on('failure', failure => {});  // {error, score, permanent} — отклонена
captcha.on('loading', () => {});       // запрос challenge в полёте
captcha.on('error', err => {});        // сетевая ошибка/таймаут
```

`failure.permanent === true` означает, что сессия уничтожена (suspicious behavior, rate limit и т.п.) и нужен `reset()`. При `incorrect answer` сессия жива — можно повторить ввод.

### Полный пример

```javascript
const captcha = new CaptchaClient({ apiBase: 'https://captcha.example.com' });
let solved = null;

captcha.on('challenge', data => {
    captcha.render(document.getElementById('captcha-box'));
});

captcha.on('success', result => {
    solved = result;
    // result.token + result.accessSignature уходят на ваш бекенд
});

captcha.on('failure', f => {
    if (f.permanent) captcha.reset();
});

document.getElementById('register-btn').addEventListener('click', async () => {
    if (!captcha.token) {
        await captcha.start();
        return;
    }
    try {
        solved = await captcha.verify(inputElement.value.trim());
    } catch (e) {
        // e.permanent, e.score — показать пользователю
    }
});

captcha.attachInput(inputElement);
```

Живое демо: `http://localhost:8090/embed-demo`

## Пример интеграции

### Фронтенд (JavaScript)

Сбор телеметрии + прохождение капчи:

```javascript
const telemetry = { mouse: [], keys: [], meta: {} };

document.addEventListener('mousemove', e => {
    if (telemetry.mouse.length < 1000)
        telemetry.mouse.push({ x: e.clientX, y: e.clientY, t: performance.now() });
});
inputElement.addEventListener('keydown', () => {
    if (telemetry.keys.length < 100)
        telemetry.keys.push({ t: performance.now() });
});

let challengeShownAt;

async function completeCaptcha(containerId) {
    const res = await fetch('/api/captcha/challenge');
    const { token, image, signature } = await res.json();

    // показываем PNG-картинку пользователю
    const img = document.createElement('img');
    img.src = image;
    img.alt = 'captcha';
    const container = document.getElementById(containerId);
    container.innerHTML = '';
    container.appendChild(img);
    challengeShownAt = performance.now();

    const answer = prompt('Введите символы с картинки');
    if (!answer) return null;

    telemetry.meta = {
        solve_time: performance.now() - challengeShownAt,
        screen: { w: screen.width, h: screen.height }
    };

    const verify = await fetch('/api/captcha/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, answer, signature, events: telemetry })
    });

    const result = await verify.json();

    if (result.success) {
        return { token, access_signature: result.access_signature };
    }
    if (result.error === 'suspicious behavior') {
        console.warn('Поведение отклонено, score:', result.score);
    }
    return null;
}

async function register(userData) {
    const captcha = await completeCaptcha('captcha-box');
    if (!captcha) return { error: 'captcha failed' };

    const response = await fetch('/api/register', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-Captcha-Token': captcha.token,
            'X-Captcha-Signature': captcha.access_signature
        },
        body: JSON.stringify(userData)
    });

    return response.json();
}
```

### Бекенд — Lua + luhtp

```lua
local json = require("cjson")

server:post("/api/register", function(req, res)
    local token = req.headers["x-captcha-token"]
    local signature = req.headers["x-captcha-signature"]

    if not token or not signature then
        res:status(400):json({ error = "captcha required" })
        return
    end

    local httpc = require("httpc")

    local validate_res = httpc.post("http://localhost:8090/api/captcha/validate", {
        headers = { ["Content-Type"] = "application/json" },
        body = json.encode({ token = token, signature = signature })
    })
    local validate_data = json.decode(validate_res.body)

    if not validate_data.success then
        res:status(400):json({ error = "invalid captcha" })
        return
    end

    httpc.post("http://localhost:8090/api/captcha/invalidate", {
        headers = { ["Content-Type"] = "application/json" },
        body = json.encode({ token = token })
    })

    local body = req:json()
    -- регистрация пользователя...

    res:json({ success = true, message = "registered" })
end)
```

### Python (requests)

```python
import requests

CAPTCHA_API = "http://localhost:8090"

def check_captcha(token, signature):
    response = requests.post(
        f"{CAPTCHA_API}/api/captcha/validate",
        json={"token": token, "signature": signature}
    )
    return response.json().get("success", False)

def register_user(user_data, token, signature):
    if not check_captcha(token, signature):
        return {"error": "Invalid captcha"}

    requests.post(
        f"{CAPTCHA_API}/api/captcha/invalidate",
        json={"token": token}
    )

    return {"success": True, "message": "User registered"}
```

### Node.js (Express)

```javascript
const axios = require('axios');

const CAPTCHA_API = 'http://localhost:8090';

app.post('/api/register', async (req, res) => {
    const token = req.headers['x-captcha-token'];
    const signature = req.headers['x-captcha-signature'];

    if (!token || !signature) {
        return res.status(400).json({ error: 'Captcha required' });
    }

    try {
        const validateRes = await axios.post(
            `${CAPTCHA_API}/api/captcha/validate`,
            { token, signature }
        );

        if (!validateRes.data.success) {
            return res.status(400).json({ error: 'Invalid captcha' });
        }

        await axios.post(
            `${CAPTCHA_API}/api/captcha/invalidate`,
            { token }
        );

        res.json({ success: true, message: 'Registered' });
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});
```

### Go

```go
package main

import (
    "bytes"
    "net/http"
)

func checkCaptcha(token, signature string) bool {
    body := `{"token": "` + token + `", "signature": "` + signature + `"}`
    resp, err := http.Post(
        "http://localhost:8090/api/captcha/validate",
        "application/json",
        bytes.NewBuffer([]byte(body)),
    )
    if err != nil {
        return false
    }
    defer resp.Body.Close()
    return resp.StatusCode == 200
}
```

## Конфигурация

В `main.lua` при создании объекта:

```lua
local load_env = require("lib.env")
load_env(".env")

local captcha = captcha_lib:new({
    text_length = 6,
    secret = os.getenv("CAPTCHA_SECRET")
})

local behavior = behavior_lib:new({
    pass_score = 60,
    min_solve_time = 1.2
})
```

В `lib/captcha.lua` параметры по умолчанию:

```lua
config = {
    secret = nil,           -- HMAC-ключ (генерируется автоматически при старте)
    token_ttl = 300,        -- время жизни токена после верификации (секунды)
    challenge_ttl = 600,    -- время жизни капчи до ввода (секунды)
    max_attempts = 3,       -- максимальное количество попыток ввода
    rate_window = 60,       -- окно rate limit (секунды)
    rate_limit = 10,        -- лимит по умолчанию (если не задан scope)
    challenge_rate_limit = 30, -- лимит challenge-запросов с одного IP в окне
    verify_rate_limit = 10,    -- лимит verify-запросов с одного IP в окне
    text_length = 6,        -- количество символов на изображении
    pow_difficulty = 18     -- сложность proof-of-work (ведущие нулевые биты)
}
```

В `lib/behavior.lua`:

```lua
config = {
    pass_score = 60,        -- минимальная оценка поведения для прохождения
    min_solve_time = 1.2,   -- минимальное разумное время решения (секунды)
    max_score_decay = 0.5   -- коэффициент затухания
}
```

HMAC-ключ берётся из переменной окружения `CAPTCHA_SECRET` (можно задать в `.env`, см. `.env.example`). Если переменная не задана или короче 16 символов, ключ генерируется из /dev/urandom при старте сервера. При генерации после перезапуска все выданные токены становятся недействительными.

## Коды ошибок

Каждый ответ об ошибке содержит строковое поле `code` для машинной обработки — клиент не должен парсить текст `error`.

| Ошибка | `code` | Причина |
|---|---|
| `rate limit exceeded` | `rate_limited` | превышен лимит запросов с IP (429), в ответе `retry_after` и заголовок `Retry-After` |
| `missing token or answer` | `bad_request` | отсутствуют обязательные параметры |
| `pow_required` | `pow_required` | PoW не передан (клиент ещё не домал) — сессия сохраняется, можно повторить |
| `invalid proof of work` | `invalid_pow` | PoW передан, но неверен — сессия уничтожается |
| `invalid signature` | `invalid_signature` | подпись не совпадает, сессия уничтожается |
| `token not found` | `token_expired` | токен не существует или уничтожен |
| `token expired` | `token_expired` | время жизни токена истекло |
| `already verified` | `bad_request` | капча уже была пройдена |
| `too many attempts` | `too_many_attempts` | превышен лимит попыток, сессия уничтожается |
| `incorrect answer` | `incorrect_answer` | неверный ответ |
| `suspicious behavior` | `suspicious_behavior` | поведенческий анализ отклонил запрос (403), токен уничтожается |
| `invalid events` | `bad_request` | events имеет неверный формат |
| `events overflow` | `bad_request` | превышены лимиты телеметрии (1000 мышь / 100 клавиш) |
| `token not verified` | `bad_request` | капча не пройдена перед validate |
| `invalid token` | `bad_request` | токен недействителен |

## Безопасность

- Ответ капчи хранится на сервере только в виде HMAC-хеша, а изображение отдаётся растровым PNG — текст ответа отсутствует в разметке и не может быть извлечён без распознавания
- Proof-of-Work: каждая попытка verify платная по CPU; неудача уничтожает сессию вместе с решённым PoW — массовые атаки экономически невыгодны
- Поведенческий анализ: боты с верным ответом и решённым PoW отклоняются по аномальной телеметрии
- Все токены подписаны HMAC-SHA256; подделка подписи уничтожает сессию
- Rate limiting на уровне IP с раздельными окнами: 30 challenge/мин и 10 verify/мин
- X-Forwarded-For учитывается только за доверенным прокси (`CAPTCHA_TRUST_PROXY=ip1,ip2`, по умолчанию выключено) — иначе IP берётся из сокета и подделать его нельзя
- Поведенческие паттерны по IP: детект скриптовых пулов и ферм по интервалам запросов
- Максимум 3 попытки ввода на одну капчу
- Одноразовое использование токенов (validate + invalidate)
- Автоматическая очистка истекших сессий на каждом запросе
- Секретный ключ генерируется при старте через /dev/urandom
- CORS настраивается в `main.lua`

## Тестирование

Откройте в браузере `http://localhost:8090` — на странице тестовый клиент с изображением капчи.

Демо встраивания на сторонний сайт: `http://localhost:8090/embed-demo` — показывает использование `CaptchaClient` как отдельного модуля: сайт сам делает интерфейс, капча даёт только инструменты.
