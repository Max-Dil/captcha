local lunet = require("lunet")
local fs    = require("lunet.fs")

local logs       = {is_debug = true}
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
    local t = os.time()
    if t ~= last_time then
        last_time        = t
        cached_timestamp = tostring(os.date("%Y-%m-%d %H:%M:%S", t))
    end
    return cached_timestamp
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
                io.stderr:write("[LOG ERROR] [" .. level .. "] Не удалось открыть файл: " .. tostring(err) .. "\n")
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
        return nil, "Аргументы должны быть строками"
    end

    if not logs.is_debug and level == "debug" then
        return nil, "debug отключен"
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

function logs:close()
    for level, fd in pairs(fds) do
        if fd then
            fs.close(fd)
            fds[level] = nil
        end
    end
end

return logs