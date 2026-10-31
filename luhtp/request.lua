local util = require("luhtp.util")
local cjson = require("cjson")

local request = {}
request.__index = request

local double_crlf = "\r\n\r\n"
local double_lf   = "\n\n"
local char_lf     = "\n"
local char_space  = " "
local char_qmark  = "?"
local char_colon  = ":"

local incomplete_request = "Incomplete request"
local invalid_request_format = "Invalid request format"
local invalid_request_line = "Invalid request line"

function request.json(self)
    if self.body then
        return cjson.decode(self.body)
    end
end

function request.parse(raw_request, client_data, req)
    local header_end_start, header_end_finish = raw_request:find(double_crlf, 1, true)
    if not header_end_start then
        header_end_start, header_end_finish = raw_request:find(double_lf, 1, true)
        if not header_end_start then
            return nil, incomplete_request
        end
    end

    local first_line_end = raw_request:find(char_lf, 1, true)
    if not first_line_end then
        return nil, invalid_request_format
    end

    local req_line_len = first_line_end - 1
    if raw_request:byte(req_line_len) == 13 then
        req_line_len = req_line_len - 1
    end

    local space1 = raw_request:find(char_space, 1, true)
    local space2 = space1 and raw_request:find(char_space, space1 + 1, true)

    if not space1 or not space2 or space2 > req_line_len then
        return nil, invalid_request_line
    end

    local method = raw_request:sub(1, space1 - 1)
    local path = raw_request:sub(space1 + 1, space2 - 1)
    local request_line = raw_request:sub(1, req_line_len)
    local body = raw_request:sub(header_end_finish + 1)

    if not req then
        req = setmetatable({
            headers = {},
            params = {},
            query = {}
        }, request)
    else
        table.clear(req.headers)
        table.clear(req.params)
        table.clear(req.query)
    end

    req.client_data = client_data
    req.raw = raw_request
    req.body = body
    req.method = method
    req.request_line = request_line

    local question_mark = path:find(char_qmark, 1, true)
    if question_mark then
        local query_string = path:sub(question_mark + 1)
        req.path = path:sub(1, question_mark - 1)
        req.query_string = query_string

        req.query = util.parse_query_string(query_string, req.query)
    else
        req.path = path
        req.query_string = nil
    end

    local pos = first_line_end + 1
    while pos < header_end_start do
        local next_newline = raw_request:find(char_lf, pos, true)
        if not next_newline or next_newline > header_end_start then
            next_newline = header_end_start
        end

        local line_len = next_newline - 1
        if raw_request:byte(line_len) == 13 then
            line_len = line_len - 1
        end

        if line_len >= pos then
            local colon = raw_request:find(char_colon, pos, true)
            if colon and colon <= line_len then
                local key = raw_request:sub(pos, colon - 1):lower()
                local val = util.trim(raw_request:sub(colon + 1, line_len))
                req.headers[key] = val
            end
        end

        pos = next_newline + 1
    end

    return req
end

return request