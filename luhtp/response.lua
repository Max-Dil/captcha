local constants = require("luhtp.constants")
local json      = require("cjson")
local util      = require("luhtp.util")
local fs        = require("lunet.fs")

local status_lines = setmetatable({}, {
    __index = function(t, code)
        local str = string.format("HTTP/1.1 %d %s\r\n", code, constants.STATUS_CODES[code] or "Unknown")
        t[code] = str
        return str
    end
})

local CRLF = "\r\n"
local buffer = {}

local response = {}
response.__index = response

function response:new()
    local obj = {
        status_code = 200,
        headers = {},
        body = ""
    }
    setmetatable(obj, response)
    obj:reset()
    return obj
end

function response:reset()
    self.status_code = 200
    self.body = ""
    table.clear(self.headers)
    self.headers["Content-Type"] = "text/html"
    self.headers["Connection"] = "keep-alive"
    return self
end

function response:status(code)
    self.status_code = code
    return self
end

function response:set_header(key, value)
    self.headers[key] = value
    return self
end

function response:send(data)
    if data then
        self.body = data
    end

    if type(self.body) == "string" and not self.headers["Content-Type"] then
        self.headers["Content-Type"] = "text/html"
    end

    return self
end

function response:send_file(file_path, mime_type)
    local stat = fs.stat(file_path)
    if not stat then
        self:status(404):send("File not found")
        return self
    end

    local fd = fs.open(file_path, "r")
    if not fd then
        self:status(500):send("Unable to open file")
        return self
    end

    local content = fs.read(fd, stat.size)
    fs.close(fd)

    if not content then
        self:status(500):send("Unable to read file")
        return self
    end

    local ext = util.get_file_extension(file_path)
    mime_type = mime_type or constants.MIME_TYPES[ext and ext:sub(2)] or "application/octet-stream"

    self:set_header("Content-Type", mime_type)
    self.body = content

    return self
end

function response:json(data)
    self:set_header("Content-Type", "application/json")
    self.body = (type(data) == "string" and data) or (type(data) == "table" and json.encode(data)) or "{}"
    return self
end

function response:close_connection()
    self.headers["Connection"] = "close"
    return self
end

function response:build()
    table.clear(buffer)

    local n = 1
    buffer[n] = status_lines[self.status_code]
    n = n + 1

    local body_str = self.body or ""
    self.headers["Content-Length"] = tostring(#body_str)

    for key, value in pairs(self.headers) do
        buffer[n] = key
        buffer[n+1] = ": "
        buffer[n+2] = value
        buffer[n+3] = CRLF
        n = n + 4
    end

    buffer[n] = CRLF
    buffer[n+1] = body_str

    return table.concat(buffer)
end

return response