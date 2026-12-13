local luhtp = require("luhtp.init")
local json = require("cjson")
local logs = require("luhtp.logs")
local load_env = require("lib.env")
local captcha_lib = require("lib.captcha")
local behavior_lib = require("lib.behavior")
local metrics_lib = require("lib.metrics")
local dashboard_lib = require("lib.dashboard")

do
    local f = io.open(".env", "r")
    if f then
        f:close()
        load_env(".env")
    end
end

local captcha_secret = os.getenv("CAPTCHA_SECRET")
if captcha_secret == "" then
    captcha_secret = nil
end
if captcha_secret and #captcha_secret < 16 then
    logs:warn_event("captcha.secret.fallback", {
        reason = "too_short",
        min_length = 16
    })
    captcha_secret = nil
end

local captcha = captcha_lib:new({
    text_length = 6,
    secret = captcha_secret
})

logs:info_event("captcha.secret.source", {
    source = captcha_secret and "env" or "generated"
})

local behavior = behavior_lib:new({
    pass_score = 60,
    min_solve_time = 1.2
})

logs:info_event("captcha.config", {
    text_length = captcha.config.text_length,
    challenge_ttl = captcha.config.challenge_ttl,
    token_ttl = captcha.config.token_ttl,
    max_attempts = captcha.config.max_attempts,
    pow_difficulty = captcha.config.pow_difficulty,
    challenge_rate_limit = captcha.config.challenge_rate_limit,
    verify_rate_limit = captcha.config.verify_rate_limit,
    rate_window = captcha.config.rate_window
})

logs:info_event("behavior.config", {
    pass_score = behavior.config.pass_score,
    min_solve_time = behavior.config.min_solve_time,
    base_score = behavior.config.base_score,
    max_score_decay = behavior.config.max_score_decay
})

local metrics = metrics_lib:new({
    path = "data/metrics.json",
    save_interval = 10
})

local admin_password = os.getenv("ADMIN_PASSWORD")
if admin_password == "" then
    admin_password = nil
end
if admin_password and #admin_password < 8 then
    logs:warn_event("admin.password.too_short", {
        reason = "fallback_to_disabled",
        min_length = 8
    })
    admin_password = nil
end

logs:info_event("admin.config", {
    enabled = admin_password ~= nil
})

local server = luhtp.server:new()

server:use(luhtp.cors({
    origins = {"*"},
    methods = {"GET", "POST", "OPTIONS"},
    headers = {"Content-Type", "Authorization", "X-Captcha-Token", "X-Captcha-Signature"}
}))

local trusted_proxies = {}
local trusted_proxy_count = 0
do
    local env = os.getenv("CAPTCHA_TRUST_PROXY")
    if env and env ~= "" then
        for ip in env:gmatch("[^,%s]+") do
            if not trusted_proxies[ip] then
                trusted_proxy_count = trusted_proxy_count + 1
            end
            trusted_proxies[ip] = true
        end
    end
end

logs:info_event("proxy.config", {
    trusted_count = trusted_proxy_count,
    wildcard = trusted_proxies["*"] == true
})

local function is_trusted_proxy(peer)
    if trusted_proxies["*"] then return true end
    return peer ~= nil and trusted_proxies[peer] == true
end

local function get_client_ip(req)
    local peer = req.client_data.host
    if is_trusted_proxy(peer) then
        local forwarded = req.headers["x-forwarded-for"]
        if forwarded then
            local ip = forwarded:match("^([^,]+)")
            logs:debug_event("client.ip.resolved", {
                id = req.id,
                peer = peer,
                forwarded = logs:sanitize(forwarded, 200),
                ip = logs:sanitize(ip, 64)
            })
            if ip and ip ~= "" then
                return ip
            end
        end
        local real = req.headers["x-real-ip"]
        if real and real ~= "" then
            logs:debug_event("client.ip.resolved", {
                id = req.id,
                peer = peer,
                real_ip = logs:sanitize(real, 64)
            })
            return real
        end
    end
    return peer or "unknown"
end

server:use(function(req, res, next)
    local removed_sessions, removed_limits = captcha:cleanup()
    local removed_history = behavior:cleanup()
    if removed_sessions + removed_limits + removed_history > 0 then
        logs:debug_event("cleanup.completed", {
            sessions = removed_sessions,
            rate_limits = removed_limits,
            ip_history = removed_history
        })
    end
    next()
end)

server:use(function(req, res, next)
    local path = req.path or ""
    local is_admin = path == "/admin"
        or path:sub(1, 7) == "/admin/"
        or path:sub(1, 11) == "/api/admin/"
    if not is_admin then
        metrics:record("request", { ip = get_client_ip(req) })
    end
    next()
end)

local function token_prefix(token)
    if not token then return "-" end
    return logs:sanitize(token, 12) .. "..."
end

local function details_json(details)
    local ok, encoded = pcall(json.encode, details)
    if ok then return logs:sanitize(encoded, 1024) end
    return "{}"
end

local function rate_limited(res, wait)
    res:status(429):set_header("Retry-After", tostring(math.max(wait or 1, 1))):json({
        success = false,
        error = "rate limit exceeded",
        code = "rate_limited",
        retry_after = math.max(wait or 1, 1)
    })
end

server:get("/", function(req, res)
    res:send_file("public/index.html")
end)

server:get("/captcha-client.js", function(req, res)
    res:set_header("Cache-Control", "no-cache")
    res:send_file("public/captcha-client.js")
end)

server:get("/embed-demo", function(req, res)
    res:send_file("public/embed-demo.html")
end)

server:get("/api/captcha/challenge", function(req, res)
    local ip = get_client_ip(req)

    local allowed, wait = captcha:check_rate_limit(ip, "challenge", captcha.config.challenge_rate_limit)
    if not allowed then
        metrics:record("challenge_rate_limited", { ip = ip, retry_after = wait })
        logs:warn_event("captcha.challenge.rate_limited", {
            id = req.id,
            ip = ip,
            retry_after = wait
        })
        rate_limited(res, wait)
        return
    end

    local token, png, expires_at, signature, pow_salt, pow_difficulty, content_type = captcha:create_challenge()
    if not token or not pow_salt or not pow_difficulty or pow_difficulty < 1 then
        logs:error_event("captcha.challenge.create_failed", {
            id = req.id,
            ip = ip,
            token = token_prefix(token),
            pow_salt = pow_salt ~= nil,
            pow_difficulty = pow_difficulty
        })
        if token then
            captcha:invalidate_token(token)
        end
        res:status(500):json({
            success = false,
            error = "failed to create challenge"
        })
        return
    end

    content_type = content_type or "image/png"
    local image = "data:" .. content_type .. ";base64," .. captcha_lib.base64(png)
    local expires_in = expires_at - os.time()

    metrics:record("challenge", {
        ip = ip,
        pow_difficulty = pow_difficulty,
        png_bytes = #png
    })

    logs:info_event("captcha.challenge.created", {
        id = req.id,
        ip = ip,
        token = token_prefix(token),
        expires_in = expires_in,
        pow_difficulty = pow_difficulty,
        image_type = content_type,
        png_bytes = #png,
        image_bytes = #image
    })

    res:json({
        success = true,
        token = token,
        image = image,
        image_type = content_type,
        expires_in = expires_in,
        signature = signature,
        pow = {
            salt = pow_salt,
            difficulty = pow_difficulty,
            algorithm = "sha256(salt + nonce)"
        }
    })
end)

server:post("/api/captcha/verify", function(req, res)
    local ip = get_client_ip(req)

    local allowed, wait = captcha:check_rate_limit(ip, "verify", captcha.config.verify_rate_limit)
    if not allowed then
        metrics:record("verify_rate_limited", { ip = ip, retry_after = wait })
        logs:warn_event("captcha.verify.rate_limited", {
            id = req.id,
            ip = ip,
            retry_after = wait
        })
        rate_limited(res, wait)
        return
    end

    local body = req:json()
    if not body or not body.token or not body.answer then
        metrics:record("bad_request", { ip = ip, code = "missing_token_or_answer" })
        logs:warn_event("captcha.verify.rejected", {
            id = req.id,
            ip = ip,
            reason = "missing_token_or_answer",
            body_bytes = req.body and #req.body or 0
        })
        res:status(400):json({
            success = false,
            error = "missing token or answer",
            code = "bad_request"
        })
        return
    end

    local events = body.events
    if events ~= nil and type(events) ~= "table" then
        metrics:record("bad_request", { ip = ip, code = "invalid_events" })
        logs:warn_event("captcha.verify.rejected", {
            id = req.id,
            ip = ip,
            token = token_prefix(body.token),
            reason = "invalid_events",
            events_type = type(events)
        })
        res:status(400):json({
            success = false,
            error = "invalid events",
            code = "bad_request"
        })
        return
    end

    if type(events) == "table" then
        local n_mouse = (type(events.mouse) == "table" and #events.mouse) or 0
        local n_keys = (type(events.keys) == "table" and #events.keys) or 0
        if n_mouse > 1000 or n_keys > 100 then
            metrics:record("bad_request", { ip = ip, code = "events_overflow" })
            logs:warn_event("captcha.verify.rejected", {
                id = req.id,
                ip = ip,
                token = token_prefix(body.token),
                reason = "events_overflow",
                mouse = n_mouse,
                keys = n_keys
            })
            res:status(400):json({
                success = false,
                error = "events overflow",
                code = "bad_request"
            })
            return
        end
    end

    local success, err = captcha:verify_challenge(body.token, body.answer, body.signature, body.pow)

    if not success then
        local code = "bad_request"
        if err == "pow_required" then
            code = "pow_required"
        elseif err == "invalid proof of work" then
            code = "invalid_pow"
        elseif err == "incorrect answer" then
            code = "incorrect_answer"
        elseif err == "too many attempts" then
            code = "too_many_attempts"
        elseif err == "token not found" or err == "token expired" then
            code = "token_expired"
        elseif err == "invalid signature" then
            code = "invalid_signature"
        end

        metrics:record("verify_failed", { ip = ip, code = code })
        logs:warn_event("captcha.verify.failed", {
            id = req.id,
            ip = ip,
            token = token_prefix(body.token),
            code = code,
            error = err
        })

        res:status(400):json({
            success = false,
            error = err,
            code = code
        })
        return
    end

    local analysis = behavior:evaluate(ip, events)

    logs:debug_event("behavior.evaluated", {
        id = req.id,
        ip = ip,
        token = token_prefix(body.token),
        score = analysis.score,
        trusted = analysis.trusted,
        ip_trusted = analysis.ip_trusted,
        details = details_json(analysis.details)
    })

    if not analysis.trusted then
        captcha:invalidate_token(body.token)
        metrics:record("suspicious", {
            ip = ip,
            score = analysis.score,
            code = "suspicious_behavior"
        })
        logs:warn_event("captcha.verify.suspicious", {
            id = req.id,
            ip = ip,
            token = token_prefix(body.token),
            score = analysis.score,
            details = details_json(analysis.details)
        })
        res:status(403):json({
            success = false,
            error = "suspicious behavior",
            code = "suspicious_behavior",
            score = analysis.score
        })
        return
    end

    metrics:record("verify_success", { ip = ip, score = analysis.score })

    logs:info_event("captcha.verify.succeeded", {
        id = req.id,
        ip = ip,
        token = token_prefix(body.token),
        score = analysis.score
    })

    res:json({
        success = true,
        message = "captcha verified",
        score = analysis.score,
        access_signature = captcha.sessions[body.token].access_signature
    })
end)

server:post("/api/captcha/validate", function(req, res)
    local ip = get_client_ip(req)

    local body = req:json()
    if not body or not body.token then
        metrics:record("bad_request", { ip = ip, code = "missing_token" })
        logs:warn_event("captcha.validate.rejected", {
            id = req.id,
            ip = ip,
            reason = "missing_token",
            body_bytes = req.body and #req.body or 0
        })
        res:status(400):json({
            success = false,
            error = "missing token"
        })
        return
    end

    local valid, signature = captcha:validate_token(body.token, body.signature)

    if not valid then
        metrics:record("validate_failed", { ip = ip, code = signature or "invalid_token" })
        logs:warn_event("captcha.validate.failed", {
            id = req.id,
            ip = ip,
            token = token_prefix(body.token),
            error = signature
        })
        res:status(400):json({
            success = false,
            error = signature or "invalid token"
        })
        return
    end

    metrics:record("validate", { ip = ip })

    logs:info_event("captcha.validate.succeeded", {
        id = req.id,
        ip = ip,
        token = token_prefix(body.token)
    })

    res:json({
        success = true,
        message = "token is valid",
        signature = signature
    })
end)

server:post("/api/captcha/invalidate", function(req, res)
    local ip = get_client_ip(req)

    local body = req:json()
    if not body or not body.token then
        metrics:record("bad_request", { ip = ip, code = "missing_token" })
        logs:warn_event("captcha.invalidate.rejected", {
            id = req.id,
            ip = ip,
            reason = "missing_token",
            body_bytes = req.body and #req.body or 0
        })
        res:status(400):json({
            success = false,
            error = "missing token"
        })
        return
    end

    local removed = captcha:invalidate_token(body.token)

    if removed then
        logs:info_event("captcha.invalidate.succeeded", {
            id = req.id,
            ip = ip,
            token = token_prefix(body.token)
        })
    else
        logs:debug_event("captcha.invalidate.unknown_token", {
            id = req.id,
            ip = ip,
            token = token_prefix(body.token)
        })
    end

    res:json({
        success = true,
        message = "token invalidated"
    })
end)

server:get("/api/health", function(req, res)
    logs:debug_event("health.check", {
        id = req.id,
        ip = get_client_ip(req)
    })
    res:json({
        success = true,
        status = "healthy",
        time = os.time()
    })
end)

local dashboard = dashboard_lib:new({
    password = admin_password,
    metrics = metrics,
    captcha = captcha,
    behavior = behavior,
    get_ip = get_client_ip,
    version = luhtp.__VERSION
})
dashboard:register(server)

local shutdown = function(success, err)
    if success then
        logs:info_event("server.shutdown.requested")
        print("Server shutdown")
        metrics:save()
        server:close()
        logs:flush()
        luhtp:close()
        os.exit()
    else
        logs:error_event("server.shutdown.failed", { error = tostring(err) })
        print("Server shutdown error", err)
    end
end

local function signal_handler(name)
    return function(success, err)
        logs:info_event("signal.received", {
            name = name,
            success = success,
            error = err
        })
        shutdown(success, err)
    end
end

luhtp.signal.register("INT", signal_handler("INT"))
luhtp.signal.register("TERM", signal_handler("TERM"))
luhtp.signal.register("HUP", signal_handler("HUP"))
luhtp.signal.register("QUIT", signal_handler("QUIT"))

server:listen("0.0.0.0", 8090, true)