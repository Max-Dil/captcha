local logs = require("luhtp.logs")

local middleware = {}
middleware.__index = middleware

function middleware:new()
    local obj = {
        stack = {}
    }
    setmetatable(obj, middleware)
    return obj
end

function middleware:use(fn)
    table.insert(self.stack, fn)
end

local function next(stack, index, req, res)
    local middleware_fn = stack[index]
    if not middleware_fn then
        return true
    end
    index = index + 1
    local called = false
    local function next_wrapper()
        if not called then
            called = true
            next(stack, index, req, res)
        end
    end
    local success, result = pcall(middleware_fn, req, res, next_wrapper)
    if not success then
        logs:error_event("middleware.error", {
            index = index,
            error = result
        })
        return false
    end
    return true
end

function middleware:run(req, res)
    return next(self.stack, 1, req, res)
end

return middleware