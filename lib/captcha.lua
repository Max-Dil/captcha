local json = require("cjson")
local ffi = require("ffi")

ffi.cdef[[
    int open(const char *pathname, int flags);
    ssize_t read(int fd, void *buf, size_t count);
    int close(int fd);
]]

local O_RDONLY = 0

local captcha = {}
captcha.__index = captcha

local chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
local chars_len = #chars

local function random_bytes(n)
    local fd = ffi.C.open("/dev/urandom", O_RDONLY)
    if fd < 0 then return nil end
    
    local buf = ffi.new("uint8_t[?]", n)
    local bytes_read = ffi.C.read(fd, buf, n)
    ffi.C.close(fd)
    
    if bytes_read ~= n then return nil end
    
    local result = {}
    for i = 0, n - 1 do
        result[i + 1] = buf[i]
    end
    return result
end

local function generate_token()
    local bytes = random_bytes(32)
    if not bytes then
        return nil
    end
    
    local token = {}
    for i = 1, 32 do
        token[i] = string.format("%02x", bytes[i])
    end
    return table.concat(token)
end

local function generate_challenge()
    local bytes = random_bytes(6)
    if not bytes then
        return nil
    end
    
    local text = {}
    for i = 1, 6 do
        local idx = (bytes[i] % chars_len) + 1
        text[i] = chars:sub(idx, idx)
    end
    return table.concat(text)
end

function captcha:new()
    local obj = {
        sessions = {},
        rate_limits = {},
        config = {
            token_ttl = 300,
            challenge_ttl = 120,
            max_attempts = 3,
            rate_window = 60,
            rate_limit = 10
        }
    }
    setmetatable(obj, captcha)
    return obj
end

function captcha:cleanup()
    local now = os.time()
    local sessions = self.sessions
    
    for token, session in pairs(sessions) do
        if session.expires_at < now then
            sessions[token] = nil
        end
    end
    
    local rate_limits = self.rate_limits
    for ip, data in pairs(rate_limits) do
        if data.window_start + self.config.rate_window < now then
            rate_limits[ip] = nil
        end
    end
end

function captcha:check_rate_limit(ip)
    local now = os.time()
    local limit_data = self.rate_limits[ip]
    
    if not limit_data then
        self.rate_limits[ip] = {
            count = 1,
            window_start = now
        }
        return true
    end
    
    if limit_data.window_start + self.config.rate_window < now then
        limit_data.count = 1
        limit_data.window_start = now
        return true
    end
    
    if limit_data.count >= self.config.rate_limit then
        return false
    end
    
    limit_data.count = limit_data.count + 1
    return true
end

function captcha:create_challenge()
    local token = generate_token()
    if not token then
        return nil, "failed to generate token"
    end
    
    local challenge = generate_challenge()
    if not challenge then
        return nil, "failed to generate challenge"
    end
    
    local now = os.time()
    self.sessions[token] = {
        challenge = challenge,
        created_at = now,
        expires_at = now + self.config.challenge_ttl,
        attempts = 0,
        verified = false
    }
    
    return token, challenge
end

function captcha:verify_challenge(token, answer)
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
    
    session.attempts = session.attempts + 1
    
    if session.attempts > self.config.max_attempts then
        self.sessions[token] = nil
        return false, "too many attempts"
    end
    
    if session.challenge ~= answer then
        return false, "incorrect answer"
    end
    
    session.verified = true
    session.verified_at = now
    session.expires_at = now + self.config.token_ttl
    
    return true
end

function captcha:validate_token(token)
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
    
    local now = os.time()
    if session.expires_at < now then
        self.sessions[token] = nil
        return false, "token expired"
    end
    
    return true
end

function captcha:invalidate_token(token)
    if token and self.sessions[token] then
        self.sessions[token] = nil
        return true
    end
    return false
end

return captcha
