local table_clear = require("table.clear")
local string_find = string.find
local string_byte = string.byte

local router = {}
router.__index = router

function router:new()
    local obj = {
        routes = {
            GET     = { static = {}, dynamic = {} },
            POST    = { static = {}, dynamic = {} },
            PUT     = { static = {}, dynamic = {} },
            DELETE  = { static = {}, dynamic = {} },
            PATCH   = { static = {}, dynamic = {} },
            HEAD    = { static = {}, dynamic = {} },
            OPTIONS = { static = {}, dynamic = {} }
        },
        groups = {},
        _params = {}
    }
    setmetatable(obj, router)
    return obj
end

function router:add_route(method, path, handler)
    if not self.routes[method] then
        error("Unsupported HTTP method: " .. method, 2)
    end

    local base_path = path
    if string_byte(base_path, -1) == 47 and base_path ~= "/" then -- 47 это '/'
        base_path = base_path:sub(1, -2)
    end

    if base_path:find(":") then
        local param_names = {}
        local pattern = base_path:gsub(":([%w_]+)", function(name)
            param_names[#param_names + 1] = name
            return "([^/]+)"
        end)

        if #param_names > 8 then
            error("Route path cannot contain more than 8 parameters: " .. path, 2)
        end

        pattern = "^" .. pattern .. "/?$"

        local dynamic_routes = self.routes[method].dynamic
        dynamic_routes[#dynamic_routes + 1] = {
            pattern = pattern,
            param_names = param_names,
            handler = handler
        }
    else
        local static_routes = self.routes[method].static
        static_routes[base_path] = handler
        if base_path ~= "/" then
            static_routes[base_path .. "/"] = handler
        end
    end
end

function router:get(path, handler) self:add_route("GET", path, handler) end
function router:post(path, handler) self:add_route("POST", path, handler) end
function router:put(path, handler) self:add_route("PUT", path, handler) end
function router:delete(path, handler) self:add_route("DELETE", path, handler) end
function router:patch(path, handler) self:add_route("PATCH", path, handler) end
function router:head(path, handler) self:add_route("HEAD", path, handler) end
function router:options(path, handler) self:add_route("OPTIONS", path, handler) end

function router:find_route(method, path)
    local method_routes = self.routes[method]
    if not method_routes then
        return nil, nil
    end

    local static_handler = method_routes.static[path]
    if static_handler then
        local p = self._params
        table_clear(p)
        return static_handler, p
    end

    local dynamic_routes = method_routes.dynamic
    for i = 1, #dynamic_routes do
        local route = dynamic_routes[i]

        local s, _, m1, m2, m3, m4, m5, m6, m7, m8 = string_find(path, route.pattern)

        if s then
            local p = self._params
            table_clear(p)

            local names = route.param_names
            local len = #names

            -- loop unrolling
            if len > 0 then
                p[names[1]] = m1
                if len > 1 then
                    p[names[2]] = m2
                    if len > 2 then
                        p[names[3]] = m3
                        if len > 3 then
                            p[names[4]] = m4
                            if len > 4 then
                                p[names[5]] = m5
                                if len > 5 then
                                    p[names[6]] = m6
                                    if len > 6 then
                                        p[names[7]] = m7
                                        if len > 7 then
                                            p[names[8]] = m8
                                        end
                                    end
                                end
                            end
                        end
                    end
                end
            end

            return route.handler, p
        end
    end

    return nil, nil
end

function router:group(prefix)
    local group_proxy = {}

    local function register(method, path, handler)
        local fullPath = prefix .. path
        if string_byte(fullPath, -1) == 47 and fullPath ~= "/" then
            fullPath = fullPath:sub(1, -2)
        end
        self:add_route(method, fullPath, handler)
    end

    group_proxy.get     = function(_, path, handler) register("GET", path, handler) end
    group_proxy.post    = function(_, path, handler) register("POST", path, handler) end
    group_proxy.put     = function(_, path, handler) register("PUT", path, handler) end
    group_proxy.delete  = function(_, path, handler) register("DELETE", path, handler) end
    group_proxy.patch   = function(_, path, handler) register("PATCH", path, handler) end
    group_proxy.head    = function(_, path, handler) register("HEAD", path, handler) end
    group_proxy.options = function(_, path, handler) register("OPTIONS", path, handler) end

    group_proxy.group   = function(_, nested_prefix)
        return self:group(prefix .. nested_prefix)
    end

    return group_proxy
end

return router