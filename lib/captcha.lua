local crypto = require("lib.crypto")
local bit = require("bit")
local band, lshift = bit.band, bit.lshift

local captcha = {}
captcha.__index = captcha

local chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
local chars_len = #chars

local function random_bytes(n)
    local f = io.open("/dev/urandom", "rb")
    if not f then return nil end
    local data = f:read(n)
    f:close()
    if not data or #data ~= n then return nil end
    local bytes = {}
    for i = 1, n do
        bytes[i] = data:byte(i)
    end
    return bytes
end

local function secure_random(max)
    local bytes = random_bytes(4)
    if not bytes then return math.random(0, max - 1) end
    local num = 0
    for i = 1, 4 do
        num = num * 256 + bytes[i]
    end
    return num % max
end

local function generate_token()
    local bytes = random_bytes(32)
    if not bytes then return nil end
    local token = {}
    for i = 1, 32 do
        token[i] = string.format("%02x", bytes[i])
    end
    return table.concat(token)
end

local function generate_text(len)
    local bytes = random_bytes(len)
    if not bytes then return nil end
    local text = {}
    for i = 1, len do
        text[i] = chars:sub((bytes[i] % chars_len) + 1, (bytes[i] % chars_len) + 1)
    end
    return table.concat(text)
end

local function hmac(secret, message)
    local block_size = 64
    local key = secret
    if #key > block_size then
        key = crypto.sha256(key)
    end
    key = key .. string.rep("\0", block_size - #key)

    local o_key = {}
    local i_key = {}
    for i = 1, block_size do
        local b = key:byte(i)
        o_key[i] = string.char(bit.bxor(b, 0x5c))
        i_key[i] = string.char(bit.bxor(b, 0x36))
    end

    local inner = crypto.sha256(table.concat(i_key) .. message)
    return crypto.sha256(table.concat(o_key) .. inner)
end

local svg_colors = { "#2c3e50", "#8e44ad", "#c0392b", "#16a085", "#2980b9", "#d35400" }

local function render_svg(text)
    local len = #text
    local width = 40 + len * 32
    local height = 90

    local parts = {}
    local n = 1
    parts[n] = string.format(
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">',
        width, height, width, height)
    n = n + 1

    parts[n] = string.format('<rect width="%d" height="%d" fill="#f4f6f8"/>', width, height)
    n = n + 1

    for i = 1, 6 do
        local x1 = secure_random(width)
        local y1 = secure_random(height)
        local x2 = secure_random(width)
        local y2 = secure_random(height)
        local cx1 = secure_random(width)
        local cy1 = secure_random(height)
        local cx2 = secure_random(width)
        local cy2 = secure_random(height)
        local color = svg_colors[secure_random(#svg_colors) + 1]
        parts[n] = string.format(
            '<path d="M%d %d Q%d %d %d %d T%d %d" stroke="%s" stroke-width="1.5" fill="none" opacity="0.5"/>',
            x1, y1, cx1, cy1, x2, y2, cx2, cy2, color)
        n = n + 1
    end

    for i = 1, len do
        local ch = text:sub(i, i)
        local x = 20 + (i - 1) * 32 + secure_random(8)
        local y = 55 + secure_random(15)
        local rot = secure_random(50) - 25
        local size = 34 + secure_random(10)
        local color = svg_colors[secure_random(#svg_colors) + 1]
        parts[n] = string.format(
            '<text x="%d" y="%d" font-family="Georgia, serif" font-size="%d" font-weight="bold" fill="%s" transform="rotate(%d %d %d)">%s</text>',
            x, y, size, color, rot, x, y, ch)
        n = n + 1
    end

    for i = 1, 60 do
        local x = secure_random(width)
        local y = secure_random(height)
        local r = 1 + secure_random(2)
        local color = svg_colors[secure_random(#svg_colors) + 1]
        parts[n] = string.format('<circle cx="%d" cy="%d" r="%d" fill="%s" opacity="0.4"/>', x, y, r, color)
        n = n + 1
    end

    parts[n] = '</svg>'

    return table.concat(parts)
end

function captcha:new(config)
    local obj = {
        sessions = {},
        rate_limits = {},
        config = {
            secret = nil,
            token_ttl = 300,
            challenge_ttl = 300,
            max_attempts = 3,
            rate_window = 60,
            rate_limit = 10,
            challenge_rate_limit = 30,
            verify_rate_limit = 10,
            text_length = 6,
            pow_difficulty = 18
        }
    }
    if config then
        for k, v in pairs(config) do
            obj.config[k] = v
        end
    end

    local secret_bytes = random_bytes(48)
    if secret_bytes then
        local s = {}
        for i = 1, 48 do
            s[i] = string.format("%02x", secret_bytes[i])
        end
        obj.config.secret = table.concat(s)
    end

    setmetatable(obj, captcha)
    return obj
end

function captcha:cleanup()
    local now = os.time()
    local removed_sessions = 0
    local removed_limits = 0
    for token, session in pairs(self.sessions) do
        if session.expires_at < now then
            self.sessions[token] = nil
            removed_sessions = removed_sessions + 1
        end
    end
    for key, data in pairs(self.rate_limits) do
        if data.window_start + (data.expires_in or self.config.rate_window) <= now then
            self.rate_limits[key] = nil
            removed_limits = removed_limits + 1
        end
    end
    return removed_sessions, removed_limits
end

function captcha:check_rate_limit(ip, scope, limit, window)
    local now = os.time()
    scope = scope or "default"
    limit = limit or self.config.rate_limit
    window = window or self.config.rate_window
    local key = ip .. "\0" .. scope
    local limit_data = self.rate_limits[key]

    if not limit_data then
        self.rate_limits[key] = { count = 1, window_start = now, expires_in = window }
        return true, 0
    end

    if limit_data.window_start + window <= now then
        limit_data.count = 1
        limit_data.window_start = now
        return true, 0
    end

    if limit_data.count >= limit then
        return false, (limit_data.window_start + window) - now
    end

    limit_data.count = limit_data.count + 1
    return true, 0
end

function captcha:sign(token, expires_at)
    return hmac(self.config.secret, token .. ":" .. tostring(expires_at))
end

function captcha:create_challenge()
    local token = generate_token()
    if not token then
        return nil, "failed to generate token"
    end

    local text = generate_text(self.config.text_length)
    if not text then
        return nil, "failed to generate challenge"
    end

    local now = os.time()
    local expires_at = now + self.config.challenge_ttl

    local pow_salt = generate_token()
    if not pow_salt then
        return nil, "failed to generate challenge"
    end

    self.sessions[token] = {
        answer_hash = hmac(self.config.secret, text:lower()),
        pow_salt = pow_salt,
        pow_difficulty = self.config.pow_difficulty,
        created_at = now,
        expires_at = expires_at,
        attempts = 0,
        verified = false
    }

    local svg = render_svg(text)

    return token, svg, expires_at, self:sign(token, expires_at), pow_salt, self.config.pow_difficulty
end

function captcha:check_pow(session, solution)
    if not session or not session.pow_salt then
        return false, "missing"
    end

    local n = tonumber(solution)
    if not n then
        return false, "missing"
    end
    if n < 0 or n ~= math.floor(n) or n > 2^53 then
        return false, "invalid"
    end

    local h = crypto.sha256(session.pow_salt .. tostring(n))
    local bits = 0
    for i = 1, 32 do
        local b = tonumber(h:sub((i - 1) * 2 + 1, i * 2), 16)
        if b == 0 then
            bits = bits + 8
        else
            for j = 7, 0, -1 do
                if band(b, lshift(1, j)) == 0 then
                    bits = bits + 1
                else
                    break
                end
            end
            break
        end
    end

    if bits >= session.pow_difficulty then
        return true
    end
    return false, "invalid"
end

function captcha:verify_challenge(token, answer, signature, pow_solution)
    if not token or not answer then
        return false, "invalid parameters"
    end

    local session = self.sessions[token]
    if not session then
        return false, "token not found"
    end

    local now = os.time()
    if session.expires_at < now then
        self.sessions[token] = nil
        return false, "token expired"
    end

    if session.verified then
        return false, "already verified"
    end

    if signature and signature ~= self:sign(token, session.expires_at) then
        self.sessions[token] = nil
        return false, "invalid signature"
    end

    local pow_ok, pow_reason = self:check_pow(session, pow_solution)
    if not pow_ok then
        -- a client that never sent a nonce learns nothing about the answer,
        -- so keep the session alive: the browser retries after mining finishes
        if pow_reason == "missing" then
            return false, "pow_required"
        end
        self.sessions[token] = nil
        return false, "invalid proof of work"
    end

    session.attempts = session.attempts + 1

    if session.attempts > self.config.max_attempts then
        self.sessions[token] = nil
        return false, "too many attempts"
    end

    if session.answer_hash ~= hmac(self.config.secret, tostring(answer):lower()) then
        return false, "incorrect answer"
    end

    session.verified = true
    session.verified_at = now
    session.expires_at = now + self.config.token_ttl
    session.access_signature = self:sign(token, session.expires_at)

    return true
end

function captcha:validate_token(token, signature)
    if not token then
        return false, "missing token"
    end

    local session = self.sessions[token]
    if not session then
        return false, "invalid token"
    end

    if not session.verified then
        return false, "token not verified"
    end

    if signature and signature ~= session.access_signature then
        return false, "invalid signature"
    end

    local now = os.time()
    if session.expires_at < now then
        self.sessions[token] = nil
        return false, "token expired"
    end

    return true, session.access_signature
end

function captcha:invalidate_token(token)
    if token and self.sessions[token] then
        self.sessions[token] = nil
        return true
    end
    return false
end

return captcha
