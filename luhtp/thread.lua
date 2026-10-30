local thread = require("lunet.thread")

local Thread = {}
Thread.__index = Thread

local CLOSED = "thread is closed"

local states = setmetatable({}, { __mode = "k" })

local function call(self, fn, ...)
    local handle = states[self]
    if not handle then
        return nil, CLOSED
    end
    return fn(handle, ...)
end

function Thread:wait()
    return call(self, thread.wait)
end

function Thread:close()
    local handle = states[self]
    if not handle then
        return CLOSED
    end
    states[self] = nil
    return thread.close(handle)
end

function Thread:is_closed()
    return states[self] == nil
end

function Thread.__close(self)
    self:close()
end

function Thread.__tostring(self)
    return states[self] and "thread" or "thread (closed)"
end

local M = {}

function M.create(func, ...)
    assert(type(func) == "function", "thread.create: function expected")

    local handle, err = thread.create(func, ...)
    if not handle then
        return nil, err
    end

    local self = setmetatable({}, Thread)
    states[self] = handle
    return self
end

return M