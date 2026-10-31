local lunet = require("lunet")
local fs    = require("lunet.fs")
local ffi   = require("ffi")
local cjson = require("cjson")

ffi.cdef[[
typedef long luhtp_time_t;
struct luhtp_timespec {
    luhtp_time_t tv_sec;
    long tv_nsec;
};
int clock_gettime(int clk_id, struct luhtp_timespec *tp);
int getpid(void);
]]

local CLOCK_REALTIME  = 0
local CLOCK_MONOTONIC = 1
local timespec        = ffi.new("struct luhtp_timespec")

local function read_clock(id)
    ffi.C.clock_gettime(id, timespec)
    return tonumber(timespec.tv_sec), tonumber(timespec.tv_nsec)
end

local logs       = {is_debug = true, pid = tonumber(ffi.C.getpid())}
local fds        = {}
local queues     = {}
local is_writing = {}
local sizes      = {}
local paths      = {}
local bakpaths   = {}

local MAX_LOG_SIZE = 5 * 1024 * 1024
local NEWLINE      = "\n"

pcall(os.execute, "mkdir -p logs")

local last_second  = 0
local cached_second = ""

local function now_iso()
    local sec, nsec = read_clock(CLOCK_REALTIME)
    if sec ~= last_second then
        last_second = sec
        cached_second = os.date("!%Y-%m-%dT%H:%M:%S", sec)
    end
    return cached_second .. string.format(".%03dZ", math.floor(nsec / 1000000))
end

function logs:monotonic()
    local sec, nsec = read_clock(CLOCK_MONOTONIC)
    return sec + nsec / 1000000000
end

function logs:sanitize(value, limit)
    local s = tostring(value == nil and "" or value)
    s = s:gsub("%c", " ")
    limit = limit or 256
    if #s > limit then
        s = s:sub(1, limit) .. "..."
    end
    return s
end

local function init_level(level)
    queues[level]     = {}
    is_writing[level] = false
    sizes[level]      = 0
    paths[level]      = "logs/" .. level .. ".log"
    bakpaths[level]   = "logs/" .. level .. ".bak.log"
end

local function flush_task(level)
    local q       = queues[level]
    local path    = paths[level]
    local bakpath = bakpaths[level]

    while #q > 0 do
        local chunk = table.concat(q)
        table.clear(q)

        local fd = fds[level]
        if not fd then
            local err
            fd, err = fs.open(path, "a")
            if not fd then
                io.stderr:write("[LOG ERROR] [" .. level .. "] cannot open " .. tostring(path) .. ": " .. tostring(err) .. "\n")
                break
            end
            fds[level] = fd

            local stat = fs.stat(path)
            sizes[level] = stat and stat.size or 0
        end

        fs.write(fd, chunk)
        sizes[level] = sizes[level] + #chunk

        if sizes[level] >= MAX_LOG_SIZE then
            fs.close(fd)
            fds[level] = nil

            os.rename(path, bakpath)
            sizes[level] = 0
        end
    end

    is_writing[level] = false
end

local function enqueue(level, encoded)
    local q = queues[level]
    if not q then
        init_level(level)
        q = queues[level]
    end

    q[#q + 1] = encoded
    q[#q + 1] = NEWLINE

    if not is_writing[level] then
        is_writing[level] = true
        lunet.spawn(function()
            flush_task(level)
        end)
    end
end

local function encode(entry, level)
    local ok, encoded = pcall(cjson.encode, entry)
    if ok then
        return encoded
    end
    return string.format('{"ts":"%s","level":"%s","pid":%d,"message":"log encoding failed"}',
        entry.ts or "", level, logs.pid)
end

function logs:write(level, message)
    if type(level) ~= "string" or type(message) ~= "string" then
        return nil, "arguments must be strings"
    end

    if not self.is_debug and level == "debug" then
        return nil, "debug disabled"
    end

    local entry = {
        ts = now_iso(),
        level = level,
        pid = self.pid,
        message = message
    }

    enqueue(level, encode(entry, level))
    return true
end

function logs:event(level, event, fields)
    if type(level) ~= "string" or type(event) ~= "string" then
        return nil, "arguments must be strings"
    end

    if not self.is_debug and level == "debug" then
        return nil, "debug disabled"
    end

    local entry = {}
    if type(fields) == "table" then
        for key, value in pairs(fields) do
            entry[key] = value
        end
    end

    entry.ts = now_iso()
    entry.level = level
    entry.pid = self.pid
    entry.event = event

    enqueue(level, encode(entry, level))
    return true
end

function logs:debug(message) return self:write("debug", message) end
function logs:info(message)  return self:write("info", message) end
function logs:warn(message)  return self:write("warning", message) end
function logs:error(message) return self:write("error", message) end

function logs:debug_event(event, fields) return self:event("debug", event, fields) end
function logs:info_event(event, fields)  return self:event("info", event, fields) end
function logs:warn_event(event, fields)  return self:event("warning", event, fields) end
function logs:error_event(event, fields) return self:event("error", event, fields) end

function logs:flush()
    local deadline = self:monotonic() + 2
    while self:monotonic() < deadline do
        local pending = false
        for level in pairs(queues) do
            if is_writing[level] or #queues[level] > 0 then
                pending = true
                break
            end
        end
        if not pending then
            return true
        end
        local ok = pcall(lunet.sleep, 0.01)
        if not ok then
            return false
        end
    end
    return false
end

function logs:close()
    for level, fd in pairs(fds) do
        if fd then
            fs.close(fd)
            fds[level] = nil
        end
    end
end

return logs