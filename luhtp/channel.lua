local channel = require("lunet.channel")

local Channel = {}
Channel.__index = Channel

local CLOSED = "channel is closed"

local states = setmetatable({}, { __mode = "k" })

local function call(self, fn, ...)
    local handle = states[self]
    if not handle then
        return nil, CLOSED
    end
    return fn(handle, ...)
end

function Channel:push(data)
    return call(self, channel.push, data)
end

function Channel:pop()
    return call(self, channel.pop)
end

function Channel:demand()
    return call(self, channel.demand)
end

function Channel:supply(data)
    return call(self, channel.supply, data)
end

function Channel:clear()
    return call(self, channel.clear)
end

function Channel:close()
    local handle = states[self]
    if not handle then
        return CLOSED
    end
    states[self] = nil
    return channel.close(handle)
end

function Channel:is_closed()
    return states[self] == nil
end

function Channel.__close(self)
    self:close()
end

function Channel.__tostring(self)
    return states[self] and "channel" or "channel (closed)"
end

local M = {}

function M.create(name)
    assert(type(name) == "string", "channel.create: name string expected")

    local handle, err = channel.create(name)
    if not handle then
        return nil, err
    end

    local self = setmetatable({}, Channel)
    states[self] = handle
    return self
end

return M