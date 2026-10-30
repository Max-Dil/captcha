# CAPTCHA System API

Полнофункциональная система капчи с REST API для интеграции в ваши проекты.

## Особенности

- Криптографически безопасная генерация токенов через /dev/urandom
- Rate limiting для защиты от DDoS
- Временные ограничения на токены (TTL)
- Ограничение попыток ввода
- Автоматическая очистка истекших сессий
- CORS поддержка для интеграции с фронтендом
- RESTful API

## Запуск сервера

```bash
./lunet main.lua
```

Сервер запустится на `http://0.0.0.0:8090`

## API Endpoints

### 1. Получить новую капчу

```
GET /api/captcha/challenge
```

Ответ:
```json
{
  "success": true,
  "token": "a1b2c3d4e5f6...",
  "challenge": "Ab3Kp9"
}
```

### 2. Проверить ответ капчи

```
POST /api/captcha/verify
Content-Type: application/json

{
  "token": "a1b2c3d4e5f6...",
  "answer": "Ab3Kp9"
}
```

Успешный ответ:
```json
{
  "success": true,
  "message": "captcha verified"
}
```

Ошибки:
```json
{
  "success": false,
  "error": "incorrect answer"
}
```

### 3. Валидация токена

Используется для проверки токена в вашем бекенде после верификации на фронтенде.

```
POST /api/captcha/validate
Content-Type: application/json

{
  "token": "a1b2c3d4e5f6..."
}
```

Ответ:
```json
{
  "success": true,
  "message": "token is valid"
}
```

### 4. Инвалидация токена

Используется после успешной регистрации/авторизации для одноразового использования токена.

```
POST /api/captcha/invalidate
Content-Type: application/json

{
  "token": "a1b2c3d4e5f6..."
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
  "time": 1698765432
}
```

## Пример интеграции

### Фронтенд (JavaScript)

```javascript
async function completeCaptcha() {
    const challenge = await fetch('/api/captcha/challenge');
    const { token, challenge: text } = await challenge.json();
    
    const userAnswer = prompt('Введите: ' + text);
    
    const verify = await fetch('/api/captcha/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, answer: userAnswer })
    });
    
    const result = await verify.json();
    
    if (result.success) {
        return token;
    }
    return null;
}

async function register(userData) {
    const captchaToken = await completeCaptcha();
    if (!captchaToken) return;
    
    const response = await fetch('/api/register', {
        method: 'POST',
        headers: { 
            'Content-Type': 'application/json',
            'X-Captcha-Token': captchaToken
        },
        body: JSON.stringify(userData)
    });
    
    return response.json();
}
```

### Бекенд (Lua + luhtp)

```lua
local captcha_api = "http://localhost:8090"

server:post("/api/register", function(req, res)
    local captcha_token = req.headers["x-captcha-token"]
    
    if not captcha_token then
        res:status(400):json({error = "captcha required"})
        return
    end
    
    local httpc = require("httpc")
    local validate_res = httpc.post(captcha_api .. "/api/captcha/validate", {
        headers = {["Content-Type"] = "application/json"},
        body = json.encode({token = captcha_token})
    })
    
    local validate_data = json.decode(validate_res.body)
    
    if not validate_data.success then
        res:status(400):json({error = "invalid captcha"})
        return
    end
    
    httpc.post(captcha_api .. "/api/captcha/invalidate", {
        headers = {["Content-Type"] = "application/json"},
        body = json.encode({token = captcha_token})
    })
    
    local body = req:json()
    
    res:json({success = true, message = "registered"})
end)
```

### Python (requests)

```python
import requests

CAPTCHA_API = "http://localhost:8090"

def validate_captcha(token):
    response = requests.post(
        f"{CAPTCHA_API}/api/captcha/validate",
        json={"token": token}
    )
    return response.json().get("success", False)

def register_user(user_data, captcha_token):
    if not validate_captcha(captcha_token):
        return {"error": "Invalid captcha"}
    
    requests.post(
        f"{CAPTCHA_API}/api/captcha/invalidate",
        json={"token": captcha_token}
    )
    
    return {"success": True, "message": "User registered"}
```

### Node.js (Express)

```javascript
const axios = require('axios');

const CAPTCHA_API = 'http://localhost:8090';

app.post('/api/register', async (req, res) => {
    const captchaToken = req.headers['x-captcha-token'];
    
    if (!captchaToken) {
        return res.status(400).json({ error: 'Captcha required' });
    }
    
    try {
        const validateRes = await axios.post(
            `${CAPTCHA_API}/api/captcha/validate`,
            { token: captchaToken }
        );
        
        if (!validateRes.data.success) {
            return res.status(400).json({ error: 'Invalid captcha' });
        }
        
        await axios.post(
            `${CAPTCHA_API}/api/captcha/invalidate`,
            { token: captchaToken }
        );
        
        res.json({ success: true, message: 'Registered' });
    } catch (error) {
        res.status(500).json({ error: 'Server error' });
    }
});
```

## Конфигурация

В `lib/captcha.lua` можно настроить параметры:

```lua
config = {
    token_ttl = 300,        -- время жизни токена после верификации (секунды)
    challenge_ttl = 120,    -- время жизни челленджа (секунды)
    max_attempts = 3,       -- максимальное количество попыток
    rate_window = 60,       -- окно rate limit (секунды)
    rate_limit = 10         -- максимальное количество запросов в окне
}
```

## Коды ошибок

- `rate limit exceeded` - превышен лимит запросов
- `missing token or answer` - отсутствуют обязательные параметры
- `token not found` - токен не найден
- `token expired` - токен истек
- `already verified` - токен уже проверен
- `too many attempts` - превышено количество попыток
- `incorrect answer` - неверный ответ
- `token not verified` - токен не прошел верификацию
- `invalid token` - недействительный токен

## Безопасность

- Токены генерируются через `/dev/urandom` (криптографически безопасный источник)
- Rate limiting на уровне IP адреса
- Автоматическая очистка истекших сессий
- Ограничение количества попыток ввода
- Одноразовое использование токенов (после invalidate)
- CORS настраивается в `main.lua`

## Тестирование

Откройте браузер и перейдите на `http://localhost:8090`
