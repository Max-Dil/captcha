local lunet = require("lunet")
local fs    = require("lunet.fs")
local ffi   = require("ffi")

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

local MAX_LOG_SIZE  = 5 * 1024 * 1024
local BRACKET_OPEN  = "["
local BRACKET_CLOSE = "] "
local NEWLINE       = "\n"

pcall(os.execute, "mkdir -p logs")

local last_time        = 0
local cached_timestamp = ""

local function get_timestamp()
    local sec, nsec = read_clock(CLOCK_REALTIME)
    if sec ~= last_time then
        last_time        = sec
        cached_timestamp = tostring(os.date("%Y-%m-%d %H:%M:%S", sec))
    end
    return cached_timestamp .. string.format(".%03d", math.floor(nsec / 1000000))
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

function logs:write(level, message)
    if type(level) ~= "string" or type(message) ~= "string" then
        return nil, "arguments must be strings"
    end

    if not self.is_debug and level == "debug" then
        return nil, "debug disabled"
    end

    local q = queues[level]
    if not q then
        init_level(level)
        q = queues[level]
    end

    local n = #q
    q[n + 1] = BRACKET_OPEN
    q[n + 2] = get_timestamp()
    q[n + 3] = BRACKET_CLOSE
    q[n + 4] = message
    q[n + 5] = NEWLINE

    if not is_writing[level] then
        is_writing[level] = true
        lunet.spawn(function()
            flush_task(level)
        end)
    end

    return true
end

function logs:debug(message) return self:write("debug", message) end
function logs:info(message)  return self:write("info", message) end
function logs:warn(message)  return self:write("warning", message) end
function logs:error(message) return self:write("error", message) end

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
