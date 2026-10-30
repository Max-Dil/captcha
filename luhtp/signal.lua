local lunet        = require("lunet")
local lunet_signal = require("lunet.signal")

local signal = {}

signal.register = function (name, callback)
    lunet.spawn(function ()
        local sig, err = lunet_signal.wait(name)
        if sig then
            callback(true)
        else
            callback(nil, err)
        end
    end)
end

signal.wait = lunet_signal.wait

return signal