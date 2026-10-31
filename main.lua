local luhtp = require("luhtp.init")
local json = require("cjson")
local logs = require("luhtp.logs")
local load_env = require("lib.env")
local captcha_lib = require("lib.captcha")
local behavior_lib = require("lib.behavior")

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
    logs:warn("CAPTCHA_SECRET too short (min 16 chars), falling back to generated secret")
    captcha_secret = nil
end

local captcha = captcha_lib:new({
    text_length = 6,
    secret = captcha_secret
})

logs:info(string.format("captcha secret source=%s", captcha_secret and "env" or "generated"))

local behavior = behavior_lib:new({
    pass_score = 60,
    min_solve_time = 1.2
})

logs:info(string.format(
    "captcha config text_length=%d challenge_ttl=%d token_ttl=%d max_attempts=%d pow_difficulty=%d challenge_rate_limit=%d verify_rate_limit=%d rate_window=%d",
    captcha.config.text_length,
    captcha.config.challenge_ttl,
    captcha.config.token_ttl,
    captcha.config.max_attempts,
    captcha.config.pow_difficulty,
    captcha.config.challenge_rate_limit,
    captcha.config.verify_rate_limit,
    captcha.config.rate_window))

logs:info(string.format(
    "behavior config pass_score=%d min_solve_time=%.2f base_score=%d max_score_decay=%.2f",
    behavior.config.pass_score,
    behavior.config.min_solve_time,
    behavior.config.base_score,
    behavior.config.max_score_decay))

local server = luhtp.server:new()

server:use(luhtp.cors({
    origins = {"*"},
    methods = {"GET", "POST", "OPTIONS"},
    headers = {"Content-Type", "Authorization", "X-Captcha-Token", "X-Captcha-Signature"}
}))

server:use(function(req, res, next)
    local removed_sessions, removed_limits = captcha:cleanup()
    local removed_history = behavior:cleanup()
    if removed_sessions + removed_limits + removed_history > 0 then
        logs:debug(string.format(
            "cleanup sessions=%d rate_limits=%d ip_history=%d",
            removed_sessions, removed_limits, removed_history))
    end
    next()
end)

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

logs:info(string.format("trusted proxies count=%d wildcard=%s", trusted_proxy_count, tostring(trusted_proxies["*"] == true)))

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
            logs:debug(string.format("client ip resolved id=%s peer=%s forwarded=%s ip=%s",
                req.id or "-", tostring(peer), logs:sanitize(forwarded, 200), logs:sanitize(ip, 64)))
            return ip
        end
        local real = req.headers["x-real-ip"]
        if real then
            logs:debug(string.format("client ip resolved id=%s peer=%s real_ip=%s",
                req.id or "-", tostring(peer), logs:sanitize(real, 64)))
            return real
        end
    end
    return peer or "unknown"
end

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
    res:send_file("public/captcha-client.js")
end)

server:get("/embed-demo", function(req, res)
    res:send_file("public/embed-demo.html")
end)

server:get("/api/captcha/challenge", function(req, res)
    local ip = get_client_ip(req)

    local allowed, wait = captcha:check_rate_limit(ip, "challenge", captcha.config.challenge_rate_limit)
    if not allowed then
        logs:warn(string.format("captcha challenge rate limited id=%s ip=%s retry_after=%d",
            req.id or "-", logs:sanitize(ip, 64), wait))
        rate_limited(res, wait)
        return
    end

    local token, png, expires_at, signature, pow_salt, pow_difficulty, content_type = captcha:create_challenge()
    if not token or not pow_salt or not pow_difficulty or pow_difficulty < 1 then
        logs:error(string.format("captcha challenge creation failed id=%s ip=%s token=%s pow_salt=%s pow_difficulty=%s",
            req.id or "-", logs:sanitize(ip, 64), token_prefix(token), tostring(pow_salt ~= nil), tostring(pow_difficulty)))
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

    logs:info(string.format("captcha challenge created id=%s ip=%s token=%s expires_in=%d pow_difficulty=%d image_type=%s png_bytes=%d image_bytes=%d",
        req.id or "-", logs:sanitize(ip, 64), token_prefix(token), expires_at - os.time(), pow_difficulty, content_type, #png, #image))

    res:json({
        success = true,
        token = token,
        image = image,
        image_type = content_type,
        expires_in = expires_at - os.time(),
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
        logs:warn(string.format("captcha verify rate limited id=%s ip=%s retry_after=%d",
            req.id or "-", logs:sanitize(ip, 64), wait))
        rate_limited(res, wait)
        return
    end

    local body = req:json()
    if not body or not body.token or not body.answer then
        logs:warn(string.format("captcha verify bad request id=%s ip=%s reason=missing_token_or_answer body_bytes=%d",
            req.id or "-", logs:sanitize(ip, 64), req.body and #req.body or 0))
        res:status(400):json({
            success = false,
            error = "missing token or answer",
            code = "bad_request"
        })
        return
    end

    local events = body.events
    if events ~= nil and type(events) ~= "table" then
        logs:warn(string.format("captcha verify bad request id=%s ip=%s token=%s reason=invalid_events events_type=%s",
            req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token), type(events)))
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
            logs:warn(string.format("captcha verify events overflow id=%s ip=%s token=%s mouse=%d keys=%d",
                req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token), n_mouse, n_keys))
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

        logs:warn(string.format("captcha verify failed id=%s ip=%s token=%s code=%s error=%s",
            req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token), code, tostring(err)))

        res:status(400):json({
            success = false,
            error = err,
            code = code
        })
        return
    end

    local analysis = behavior:evaluate(ip, events)

    logs:debug(string.format("behavior evaluated id=%s ip=%s token=%s score=%d trusted=%s ip_trusted=%s details=%s",
        req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token), analysis.score,
        tostring(analysis.trusted), tostring(analysis.ip_trusted), details_json(analysis.details)))

    if not analysis.trusted then
        captcha:invalidate_token(body.token)
        logs:warn(string.format("captcha suspicious behavior id=%s ip=%s token=%s score=%d details=%s",
            req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token), analysis.score, details_json(analysis.details)))
        res:status(403):json({
            success = false,
            error = "suspicious behavior",
            code = "suspicious_behavior",
            score = analysis.score
        })
        return
    end

    logs:info(string.format("captcha verified id=%s ip=%s token=%s score=%d",
        req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token), analysis.score))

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
        logs:warn(string.format("captcha validate bad request id=%s ip=%s reason=missing_token body_bytes=%d",
            req.id or "-", logs:sanitize(ip, 64), req.body and #req.body or 0))
        res:status(400):json({
            success = false,
            error = "missing token"
        })
        return
    end

    local valid, signature = captcha:validate_token(body.token, body.signature)

    if not valid then
        logs:warn(string.format("captcha validate failed id=%s ip=%s token=%s error=%s",
            req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token), tostring(signature)))
        res:status(400):json({
            success = false,
            error = signature or "invalid token"
        })
        return
    end

    logs:info(string.format("captcha validated id=%s ip=%s token=%s",
        req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token)))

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
        logs:warn(string.format("captcha invalidate bad request id=%s ip=%s reason=missing_token body_bytes=%d",
            req.id or "-", logs:sanitize(ip, 64), req.body and #req.body or 0))
        res:status(400):json({
            success = false,
            error = "missing token"
        })
        return
    end

    local removed = captcha:invalidate_token(body.token)

    if removed then
        logs:info(string.format("captcha invalidated id=%s ip=%s token=%s",
            req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token)))
    else
        logs:debug(string.format("captcha invalidate unknown token id=%s ip=%s token=%s",
            req.id or "-", logs:sanitize(ip, 64), token_prefix(body.token)))
    end

    res:json({
        success = true,
        message = "token invalidated"
    })
end)

server:get("/api/health", function(req, res)
    logs:debug(string.format("health check id=%s ip=%s",
        req.id or "-", logs:sanitize(get_client_ip(req), 64)))
    res:json({
        success = true,
        status = "healthy",
        time = os.time()
    })
end)

local shutdown = function(success, err)
    if success then
        logs:info("server shutdown requested")
        print("Server shutdown")
        server:close()
        logs:flush()
        luhtp:close()
        os.exit()
    else
        logs:error(string.format("server shutdown error: %s", tostring(err)))
        print("Server shutdown error", err)
    end
end

local function signal_handler(name)
    return function(success, err)
        logs:info(string.format("signal received name=%s success=%s error=%s",
            name, tostring(success), tostring(err)))
        shutdown(success, err)
    end
end

luhtp.signal.register("INT", signal_handler("INT"))
luhtp.signal.register("TERM", signal_handler("TERM"))
luhtp.signal.register("HUP", signal_handler("HUP"))
luhtp.signal.register("QUIT", signal_handler("QUIT"))

server:listen("0.0.0.0", 8090, true)
