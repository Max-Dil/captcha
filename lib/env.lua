-- main/libs/env.lua
local ffi = require("ffi")

ffi.cdef[[
    int setenv(const char *name, const char *value, int overwrite);
]]

local function setenv(name, value)
    return ffi.C.setenv(name, value, 1)
end

local function load_env_file(filename)
    local file = io.open(filename, "r")
    if not file then
        io.stderr:write("Error open file: " .. filename .. "\n")
        return false
    end

    for line in file:lines() do
        line = line:match("^%s*(.-)%s*$")
        if line ~= "" and not line:match("^#") then
            local key, val = line:match("^([%w_]+)=(.*)$")
            if key then
                val = val:match("^[\"']?(.-)[\"']?$")
                setenv(key, val)
            else
                io.stderr:write("Line error: " .. line .. "\n")
            end
        end
    end
    file:close()
    return true
end

return load_env_file