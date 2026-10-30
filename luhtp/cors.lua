local function build_lookup(list)
    local lookup = {}
    for _, item in ipairs(list) do
        lookup[item:lower()] = true
    end
    return lookup
end

local cors = function(options)
    options = options or {}
    local allowed_origins = options.origins or {"*"}
    local allowed_methods = options.methods or {"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"}
    local allowed_headers = options.headers or {"Content-Type", "Authorization", "X-Requested-With"}
    local allow_credentials = options.credentials or false
    local max_age = options.max_age or 86400

    local origins_lookup = build_lookup(allowed_origins)
    local methods_lookup = build_lookup(allowed_methods)
    local headers_lookup = build_lookup(allowed_headers)

    local function check_method(method)
        if not methods_lookup[method:lower()] then
            return false
        end
        return true
    end

    return function(req, res, next)
        local origin = req.headers.origin

        if not origin then
            return next()
        end

        local current_origin = "*"

        if origins_lookup[origin] then
            current_origin = origin
        elseif origins_lookup["*"] then
            current_origin = "*"
        else
            current_origin = "null"
        end

        if allow_credentials and current_origin == "*" then
            current_origin = origin or "null"
        end

        res:set_header("Access-Control-Allow-Origin", current_origin)
        res:set_header("Access-Control-Allow-Methods", table.concat(allowed_methods, ", "))
        res:set_header("Access-Control-Allow-Headers", table.concat(allowed_headers, ", "))

        if allow_credentials and current_origin ~= "*" then
            res:set_header("Access-Control-Allow-Credentials", "true")
        end

        if max_age then
            res:set_header("Access-Control-Max-Age", tostring(max_age))
        end

        if req.method == "OPTIONS" then
            local requested_method = req.headers["access-control-request-method"]
            if requested_method and not check_method(requested_method) then
                res:status(405):send("Method not allowed by CORS policy: " .. requested_method)
                return
            end

            local requested_headers = req.headers["access-control-request-headers"]
            if requested_headers then
                for header in requested_headers:gmatch("[^,]+") do
                    header = header:gsub("^%s+", ""):gsub("%s+$", ""):lower()
                    if not headers_lookup[header] then
                        res:status(400):send("Header not allowed by CORS policy: " .. header)
                        return
                    end
                end
            end

            res:status(204):send("0")
            return
        end

        if not check_method(req.method) then
            res:status(405):send("Method not allowed by CORS policy")
            return
        end

        next()
    end
end

return cors