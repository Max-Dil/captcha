# CAPTCHA System API

Система капчи с REST API для интеграции в ваши проекты. Ответ капчи никогда не передаётся клиенту — он рендерится в SVG-изображение на сервере и хранится только в виде HMAC-хеша.

## Особенности

- SVG-капча, генерируемая на сервере (искажения, шум, повороты символов)
- Ответ хранится только как HMAC-SHA256 хеш — утечка JSON не раскрывает ответ
- HMAC-подписи токенов — защита от подделки запросов
- Криптографически безопасная генерация через /dev/urandom
- Rate limiting для защиты от спама и DDoS
- Временные ограничения на токены (TTL)
- Ограничение попыток ввода
- Автоматическая очистка истекших сессий
- CORS поддержка для интеграции с фронтендом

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
   |<-- token + SVG + signature ------|                          |
   |                                  |                          |
   |-- POST /verify {answer} -------->|                          |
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
  "image": "<svg xmlns=\"http://www.w3.org/2000/svg\" ...>...</svg>",
  "expires_in": 120,
  "signature": "31f277b48a80af65369780cddd9729de..."
}
```

- `token` — идентификатор сессии капчи
- `image` — SVG-изображение с искажёнными символами (отображается в браузере)
- `expires_in` — время жизни капчи в секундах
- `signature` — HMAC-подпись, обязательна при verify

Ответ никогда не содержит сам текст капчи.

### 2. Проверить ответ

```
POST /api/captcha/verify
Content-Type: application/json

{
  "token": "9c2d177915a99399e501b4472f148856dd7...",
  "answer": "ab3kp9",
  "signature": "31f277b48a80af65369780cddd9729de..."
}
```

Успешный ответ:
```json
{
  "success": true,
  "message": "captcha verified",
  "access_signature": "31f277b48a80af65369780cddd9729de..."
}
```

`access_signature` передаётся в ваш бекенд для проверки токена.

Ошибки:
```json
{
  "success": false,
  "error": "incorrect answer"
}
```

Неверная подпись или превышение попыток уничтожает сессию — потребуется новая капча. Регистр ответа не важен.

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

## Пример интеграции

### Фронтенд (JavaScript)

```javascript
async function completeCaptcha(containerId) {
    const res = await fetch('/api/captcha/challenge');
    const { token, image, signature } = await res.json();

    // показываем SVG-картинку пользователю
    document.getElementById(containerId).innerHTML = image;

    const answer = prompt('Введите символы с картинки');
    if (!answer) return null;

    const verify = await fetch('/api/captcha/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, answer, signature })
    });

    const result = await verify.json();

    if (result.success) {
        return { token, access_signature: result.access_signature };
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
local captcha = captcha_lib:new({
    text_length = 6
})
```

В `lib/captcha.lua` параметры по умолчанию:

```lua
config = {
    secret = nil,           -- HMAC-ключ (генерируется автоматически при старте)
    token_ttl = 300,        -- время жизни токена после верификации (секунды)
    challenge_ttl = 120,    -- время жизни капчи до ввода (секунды)
    max_attempts = 3,       -- максимальное количество попыток ввода
    rate_window = 60,       -- окно rate limit (секунды)
    rate_limit = 10,        -- максимальное количество запросов с одного IP в окне
    text_length = 6         -- количество символов на изображении
}
```

HMAC-ключ генерируется из /dev/urandom при каждом старте сервера. После перезапуска все выданные токены становятся недействительными.

## Коды ошибок

| Ошибка | Причина |
|---|---|
| `rate limit exceeded` | превышен лимит запросов с IP (429) |
| `missing token or answer` | отсутствуют обязательные параметры |
| `invalid signature` | подпись не совпадает, сессия уничтожается |
| `token not found` | токен не существует или уничтожен |
| `token expired` | время жизни токена истекло |
| `already verified` | капча уже была пройдена |
| `too many attempts` | превышен лимит попыток, сессия уничтожается |
| `incorrect answer` | неверный ответ |
| `token not verified` | капча не пройдена перед validate |
| `invalid token` | токен недействителен |

## Безопасность

- Ответ капчи существует только на сервере в виде HMAC-хеша — клиент получает только изображение
- Все токены подписаны HMAC-SHA256; подделка подписи уничтожает сессию
- Rate limiting на уровне IP: 10 запросов в минуту на challenge и verify
- Максимум 3 попытки ввода на одну капчу
- Одноразовое использование токенов (validate + invalidate)
- Автоматическая очистка истекших сессий на каждом запросе
- Секретный ключ генерируется при старте через /dev/urandom
- CORS настраивается в `main.lua`

## Тестирование

Откройте в браузере `http://localhost:8090` — на странице тестовый клиент с изображением капчи.
