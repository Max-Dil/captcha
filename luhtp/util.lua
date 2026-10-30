local util = {}

local s_gsub   = string.gsub
local s_match  = string.match
local s_gmatch = string.gmatch
local s_find   = string.find
local s_char   = string.char
local io_open  = io.open

local hex_to_char = {}
for i = 0, 255 do
    local hex_lower = string.format("%02x", i)
    local hex_upper = string.format("%02X", i)
    local char = s_char(i)
    hex_to_char[hex_lower] = char
    hex_to_char[hex_upper] = char
end

function util.url_decode(str)
    if not str then return "" end

    if not s_find(str, "[+%%]") then return str end

    str = s_gsub(str, "+", " ")
    str = s_gsub(str, "%%(%x%x)", hex_to_char)
    return str
end

function util.parse_query_string(query, out_table)
    local params = out_table or {}
    if not query or query == "" then return params end

    for key, value in s_gmatch(query, "([^&=]+)=([^&=]*)") do
        params[util.url_decode(key)] = util.url_decode(value)
    end

    return params
end

function util.trim(str)
    if not s_find(str, "^%s") and not s_find(str, "%s$") then
        return str
    end

    return s_match(str, "^%s*(.-)%s*$") or str
end

function util.get_file_extension(filename)
    return s_match(filename, "(%.[^.]+)$")
end

local ffi_access
if type(jit) == "table" then
    local ffi = require("ffi")
    pcall(function()
        ffi.cdef[[ int access(const char *pathname, int mode); ]]
        ffi_access = ffi.C.access
    end)
end

function util.file_exists(path)
    if ffi_access then
        return ffi_access(path, 0) == 0
    end

    local file = io_open(path, "r")
    if file then
        file:close()
        return true
    end
    return false
end

return util