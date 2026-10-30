local luhtp = require("luhtp.init")
local json = require("cjson")
local captcha_lib = require("lib.captcha")

local captcha = captcha_lib:new()
local server = luhtp.server:new()

server:use(luhtp.cors({
    origins = {"*"},
    methods = {"GET", "POST", "OPTIONS"},
    headers = {"Content-Type", "Authorization", "X-Captcha-Token"}
}))

server:use(function(req, res, next)
    captcha:cleanup()
    next()
end)

local function get_client_ip(req)
    local forwarded = req.headers["x-forwarded-for"]
    if forwarded then
        return forwarded:match("^([^,]+)")
    end
    
    local real_ip = req.headers["x-real-ip"]
    if real_ip then
        return real_ip
    end
    
    return req.client_data.host or "unknown"
end

server:get("/", function(req, res)
    res:send_file("public/index.html")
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
    
    local token, challenge = captcha:create_challenge()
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
        challenge = challenge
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
    
    local success, err = captcha:verify_challenge(body.token, body.answer)
    
    if not success then
        res:status(400):json({
            success = false,
            error = err
        })
        return
    end
    
    res:json({
        success = true,
        message = "captcha verified"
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
    
    local valid, err = captcha:validate_token(body.token)
    
    if not valid then
        res:status(400):json({
            success = false,
            error = err
        })
        return
    end
    
    res:json({
        success = true,
        message = "token is valid"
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
