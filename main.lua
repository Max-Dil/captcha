local luhtp = require("luhtp.init")
local json = require("cjson")
local captcha_lib = require("lib.captcha")
local behavior_lib = require("lib.behavior")

local captcha = captcha_lib:new({
    text_length = 6
})

local behavior = behavior_lib:new({
    pass_score = 60,
    min_solve_time = 1.2
})

local server = luhtp.server:new()

server:use(luhtp.cors({
    origins = {"*"},
    methods = {"GET", "POST", "OPTIONS"},
    headers = {"Content-Type", "Authorization", "X-Captcha-Token", "X-Captcha-Signature"}
}))

server:use(function(req, res, next)
    captcha:cleanup()
    behavior:cleanup()
    next()
end)

local function get_client_ip(req)
    local forwarded = req.headers["x-forwarded-for"]
    if forwarded then
        return forwarded:match("^([^,]+)")
    end
    return req.headers["x-real-ip"] or req.client_data.host or "unknown"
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

    if not captcha:check_rate_limit(ip) then
        res:status(429):json({
            success = false,
            error = "rate limit exceeded"
        })
        return
    end

    local token, svg, expires_at, signature, pow_salt, pow_difficulty = captcha:create_challenge()
    if not token then
        res:status(500):json({
            success = false,
            error = "failed to create challenge"
        })
        return
    end

    res:json({
        success = true,
        token = token,
        image = svg,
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

    if not captcha:check_rate_limit(ip) then
        res:status(429):json({
            success = false,
            error = "rate limit exceeded"
        })
        return
    end

    local body = req:json()
    if not body or not body.token or not body.answer then
        res:status(400):json({
            success = false,
            error = "missing token or answer"
        })
        return
    end

    local success, err = captcha:verify_challenge(body.token, body.answer, body.signature, body.pow)

    if not success then
        res:status(400):json({
            success = false,
            error = err
        })
        return
    end

    local events = body.events
    if events ~= nil and type(events) ~= "table" then
        res:status(400):json({
            success = false,
            error = "invalid events"
        })
        return
    end

    if type(events) == "table" then
        local n_mouse = (type(events.mouse) == "table" and #events.mouse) or 0
        local n_keys = (type(events.keys) == "table" and #events.keys) or 0
        if n_mouse > 1000 or n_keys > 100 then
            res:status(400):json({
                success = false,
                error = "events overflow"
            })
            return
        end
    end

    local analysis = behavior:evaluate(ip, events)

    if not analysis.trusted then
        captcha:invalidate_token(body.token)
        res:status(403):json({
            success = false,
            error = "suspicious behavior",
            score = analysis.score
        })
        return
    end

    res:json({
        success = true,
        message = "captcha verified",
        score = analysis.score,
        access_signature = captcha.sessions[body.token].access_signature
    })
end)

server:post("/api/captcha/validate", function(req, res)
    local body = req:json()
    if not body or not body.token then
        res:status(400):json({
            success = false,
            error = "missing token"
        })
        return
    end

    local valid, signature = captcha:validate_token(body.token, body.signature)

    if not valid then
        res:status(400):json({
            success = false,
            error = signature or "invalid token"
        })
        return
    end

    res:json({
        success = true,
        message = "token is valid",
        signature = signature
    })
end)

server:post("/api/captcha/invalidate", function(req, res)
    local body = req:json()
    if not body or not body.token then
        res:status(400):json({
            success = false,
            error = "missing token"
        })
        return
    end

    captcha:invalidate_token(body.token)

    res:json({
        success = true,
        message = "token invalidated"
    })
end)

server:get("/api/health", function(req, res)
    res:json({
        success = true,
        status = "healthy",
        time = os.time()
    })
end)

local shutdown = function(success, err)
    if success then
        print("Server shutdown")
        server:close()
        luhtp:close()
        os.exit()
    else
        print("Server shutdown error", err)
    end
end

luhtp.signal.register("INT", shutdown)
luhtp.signal.register("TERM", shutdown)
luhtp.signal.register("HUP", shutdown)
luhtp.signal.register("QUIT", shutdown)

server:listen("0.0.0.0", 8090, true)
