package.cpath = package.cpath .. ";./bin/?.so"

table.clear  = require("table.clear")
table.new    = require("table.new")
table.unpack = unpack or table.unpack

local lunet      = require("lunet")
local logs       = require("luhtp.logs")
local server     = require("luhtp.server")
local signal     = require("luhtp.signal")
local pool       = require("luhtp.pool")
local middleware = require("luhtp.middleware")
local request    = require("luhtp.request")
local response   = require("luhtp.response")
local util       = require("luhtp.util")
local router     = require("luhtp.router")
local constants  = require("luhtp.constants")
local ws         = require("luhtp.ws")
local cors       = require("luhtp.cors")

local luhtp = {
    sleep      = lunet.sleep,
    spawn      = lunet.spawn,
    server     = server,
    logs       = logs,
    signal     = signal,
    pool       = pool,
    middleware = middleware,
    request    = request,
    response   = response,
    util       = util,
    router     = router,
    constants  = constants,
    ws         = ws,
    cors       = cors,
    __VERSION = "1.0"
}

function luhtp:close()
    self.logs:close()
end

logs:write("info", string.format("luhtp v%s", luhtp.__VERSION))

return luhtp