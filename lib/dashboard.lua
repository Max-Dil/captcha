local bit = require("bit")
local util = require("luhtp.util")
local logs = require("luhtp.logs")
local crypto = require("lib.crypto")

local dashboard = {}
dashboard.__index = dashboard

local COOKIE_NAME = "captcha_admin"
local DEFAULT_SESSION_TTL = 12 * 3600
local LOGIN_WINDOW = 600
local LOGIN_MAX_ATTEMPTS = 5
local LOGIN_BLOCK_TIME = 900
local MAX_LOGIN_BODY = 4096

local function random_hex(size)
    local file = io.open("/dev/urandom", "rb")
    if file then
        local data = file:read(size)
        file:close()
        if data and #data == size then
            local parts = {}
            for i = 1, #data do
                parts[i] = string.format("%02x", data:byte(i))
            end
            return table.concat(parts)
        end
    end
    return crypto.sha256(tostring(os.time()) .. tostring({}) .. tostring(math.random()))
end

local function secure_eq(a, b)
    if type(a) ~= "string" or type(b) ~= "string" then
        return false
    end
    local diff = 0
    local size = math.max(#a, #b)
    for i = 1, size do
        local x = a:byte(i) or 0
        local y = b:byte(i) or 0
        diff = bit.bor(diff, bit.bxor(x, y))
    end
    return diff == 0 and #a == #b
end

local function parse_cookies(req)
    local cookies = {}
    local header = req.headers and req.headers.cookie
    if not header then
        return cookies
    end
    for pair in header:gmatch("[^;]+") do
        local key, value = pair:match("^%s*([^=]+)=%s*(.-)%s*$")
        if key then
            cookies[key] = value
        end
    end
    return cookies
end

local function count_keys(source)
    local count = 0
    for _ in pairs(source or {}) do
        count = count + 1
    end
    return count
end

local function admin_headers(res)
    res:set_header("Cache-Control", "no-store")
    res:set_header("X-Frame-Options", "DENY")
    res:set_header("X-Content-Type-Options", "nosniff")
    res:set_header("Referrer-Policy", "no-referrer")
end

local function redirect(res, location, status)
    res:status(status or 302)
    res:set_header("Location", location)
    res:send("")
end

local function cookie_header(value, max_age)
    return string.format("%s=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d",
        COOKIE_NAME, value, max_age)
end

function dashboard:new(options)
    options = options or {}
    local obj = {
        password = options.password,
        session_ttl = options.session_ttl or DEFAULT_SESSION_TTL,
        metrics = options.metrics,
        captcha = options.captcha,
        behavior = options.behavior,
        get_ip = options.get_ip,
        version = options.version or "1.0",
        sessions = {},
        attempts = {}
    }
    setmetatable(obj, dashboard)
    return obj
end

function dashboard:client_ip(req)
    local ip
    if self.get_ip then
        ip = self.get_ip(req)
    else
        ip = req.client_data and req.client_data.host
    end
    if type(ip) ~= "string" or ip == "" then
        return "unknown"
    end
    return ip
end

function dashboard:cleanup()
    local now = os.time()
    for token, session in pairs(self.sessions) do
        if session.expires_at <= now then
            self.sessions[token] = nil
        end
    end
    for ip, state in pairs(self.attempts) do
        if state.blocked_until and state.blocked_until <= now and state.window_start + LOGIN_WINDOW <= now then
            self.attempts[ip] = nil
        end
    end
end

function dashboard:get_session(req)
    local token = parse_cookies(req)[COOKIE_NAME]
    if not token then
        return nil
    end
    local session = self.sessions[token]
    if not session then
        return nil
    end
    if session.expires_at <= os.time() then
        self.sessions[token] = nil
        return nil
    end
    return token, session
end

function dashboard:login_allowed(ip)
    local now = os.time()
    local state = self.attempts[ip]
    if not state then
        return true, 0
    end
    if state.blocked_until and now < state.blocked_until then
        return false, state.blocked_until - now
    end
    if state.window_start + LOGIN_WINDOW <= now then
        self.attempts[ip] = nil
        return true, 0
    end
    if state.count >= LOGIN_MAX_ATTEMPTS then
        state.blocked_until = now + LOGIN_BLOCK_TIME
        return false, LOGIN_BLOCK_TIME
    end
    return true, 0
end

function dashboard:login_failed(ip)
    local now = os.time()
    local state = self.attempts[ip]
    if not state or state.window_start + LOGIN_WINDOW <= now then
        state = { count = 0, window_start = now }
        self.attempts[ip] = state
    end
    state.count = state.count + 1
    if state.count >= LOGIN_MAX_ATTEMPTS then
        state.blocked_until = now + LOGIN_BLOCK_TIME
    end
    return state
end

function dashboard:create_session(ip)
    local token = random_hex(32)
    local now = os.time()
    self.sessions[token] = {
        created_at = now,
        expires_at = now + self.session_ttl,
        ip = ip
    }
    return token
end

function dashboard:serve_login(req, res)
    admin_headers(res)
    if self:get_session(req) then
        redirect(res, "/admin")
        return
    end
    res:set_header("Content-Type", "text/html; charset=utf-8")
    res:send_file("public/admin-login.html")
end

function dashboard:serve_dashboard(req, res)
    admin_headers(res)
    local token = self:get_session(req)
    if not token then
        redirect(res, "/admin/login")
        return
    end
    res:set_header("Content-Type", "text/html; charset=utf-8")
    res:send_file("public/admin.html")
end

function dashboard:handle_login(req, res)
    admin_headers(res)
    if not self.password or self.password == "" then
        res:status(503):json({
            success = false,
            error = "admin password is not configured"
        })
        return
    end

    local ip = self:client_ip(req)
    local allowed, wait = self:login_allowed(ip)
    if not allowed then
        logs:warn_event("admin.login.rate_limited", { ip = ip, retry_after = wait })
        if self.metrics then
            self.metrics:record("admin_login_failed", { ip = ip, code = "rate_limited" })
        end
        redirect(res, "/admin/login?error=rate")
        return
    end

    local body = req.body or ""
    if #body > MAX_LOGIN_BODY then
        res:status(413):json({ success = false, error = "request body too large" })
        return
    end

    local params = {}
    local content_type = req.headers["content-type"] or ""
    if content_type:find("application/json", 1, true) then
        local ok, decoded = pcall(req.json, req)
        if ok and type(decoded) == "table" then
            params = decoded
        end
    else
        params = util.parse_query_string(body, {})
    end

    local password = params.password
    if not secure_eq(password, self.password) then
        local state = self:login_failed(ip)
        logs:warn_event("admin.login.failed", { ip = ip, attempts = state.count })
        if self.metrics then
            self.metrics:record("admin_login_failed", { ip = ip, code = "invalid_password" })
        end
        if state.blocked_until then
            redirect(res, "/admin/login?error=rate")
        else
            redirect(res, "/admin/login?error=invalid")
        end
        return
    end

    self.attempts[ip] = nil
    local token = self:create_session(ip)
    res:set_header("Set-Cookie", cookie_header(token, self.session_ttl))
    logs:info_event("admin.login.success", { ip = ip })
    if self.metrics then
        self.metrics:record("admin_login_success", { ip = ip })
    end
    redirect(res, "/admin")
end

function dashboard:handle_logout(req, res)
    admin_headers(res)
    local token = parse_cookies(req)[COOKIE_NAME]
    if token then
        self.sessions[token] = nil
    end
    res:set_header("Set-Cookie", cookie_header("", 0))
    redirect(res, "/admin/login")
end

function dashboard:handle_stats(req, res)
    admin_headers(res)
    if not self:get_session(req) then
        res:status(401):json({ success = false, error = "unauthorized" })
        return
    end

    self:cleanup()

    local captcha = self.captcha
    local behavior = self.behavior
    local active = {
        sessions = captcha and count_keys(captcha.sessions) or 0,
        verified_sessions = 0,
        pending_sessions = 0,
        behavior_ips = behavior and count_keys(behavior.ip_history) or 0,
        rate_limit_entries = captcha and count_keys(captcha.rate_limits) or 0,
        admin_sessions = count_keys(self.sessions)
    }

    if captcha then
        for _, session in pairs(captcha.sessions) do
            if session.verified then
                active.verified_sessions = active.verified_sessions + 1
            else
                active.pending_sessions = active.pending_sessions + 1
            end
        end
    end

    local days = tonumber(req.query.days) or 7
    local data = self.metrics:stats(days, { active = active })
    data.version = self.version
    res:json(data)
end

function dashboard:register(server)
    server:get("/admin", function(req, res)
        self:serve_dashboard(req, res)
    end)

    server:get("/admin/login", function(req, res)
        self:serve_login(req, res)
    end)

    server:post("/admin/login", function(req, res)
        self:handle_login(req, res)
    end)

    server:post("/admin/logout", function(req, res)
        self:handle_logout(req, res)
    end)

    server:get("/api/admin/stats", function(req, res)
        self:handle_stats(req, res)
    end)
end

return dashboard