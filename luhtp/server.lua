-- lunet
local lunet  = require("lunet")
local socket = require('lunet.socket')
-- luhtp
local logs       = require("luhtp.logs")
local middleware = require("luhtp.middleware")
local router     = require("luhtp.router")
local pool       = require("luhtp.pool")
local request    = require("luhtp.request")
local response   = require("luhtp.response")

socket.set_read_buffer_size(4096) -- 4kb

local client = {}
client.__index = client

local crlf                   = "\r\n\r\n"
local content_length_pattern = "[Cc]ontent%-[Ll]ength:%s*(%d+)"

local request_counter = 0

local sensitive_query_keys = {
    token = true,
    signature = true,
    answer = true,
    password = true,
    secret = true
}

local function redact_query(query_string)
    if not query_string or query_string == "" then
        return ""
    end
    return (query_string:gsub("([^&=]+)=([^&]*)", function(key, value)
        local lower = key:lower()
        if sensitive_query_keys[lower] or lower:find("token", 1, true)
            or lower:find("signature", 1, true) or lower:find("answer", 1, true) then
            return key .. "=<redacted>"
        end
        return key .. "=" .. value
    end))
end

local function log_request(req, res, client, started)
    local elapsed = (logs:monotonic() - started) * 1000
    local peer = string.format("%s:%d", client.host or "unknown", client.port or 0)
    local query = redact_query(req.query_string)
    if query ~= "" then
        query = "?" .. query
    end

    local line = string.format(
        'request id=%s peer=%s method=%s path="%s%s" status=%d bytes=%d body_bytes=%d duration=%.2fms ua="%s" origin="%s" referer="%s" forwarded="%s"',
        req.id or "-",
        peer,
        req.method or "-",
        logs:sanitize(req.path, 512),
        logs:sanitize(query, 512),
        res.status_code,
        #(res.body or ""),
        req.body and #req.body or 0,
        elapsed,
        logs:sanitize(req.headers["user-agent"], 200),
        logs:sanitize(req.headers["origin"], 200),
        logs:sanitize(req.headers["referer"], 200),
        logs:sanitize(req.headers["x-forwarded-for"] or req.headers["x-real-ip"], 200)
    )

    local level = "info"
    if res.status_code >= 500 then
        level = "error"
    elseif res.status_code >= 400 then
        level = "warning"
    end
    logs:write(level, line)
end

local function log_request_detail(req)
    local content_type = logs:sanitize(req.headers["content-type"], 120)
    local content_length = logs:sanitize(req.headers["content-length"], 32)
    local accept = logs:sanitize(req.headers["accept"], 120)
    local connection = logs:sanitize(req.headers["connection"], 32)
    logs:debug(string.format(
        'request detail id=%s content_type="%s" content_length="%s" accept="%s" connection="%s" raw_bytes=%d',
        req.id or "-", content_type, content_length, accept, connection, #(req.raw or "")))
end

local _client_obj
local function __client_listen()
    local obj = _client_obj
    local buffer = ""
    local headers_received = false
    local content_length = 0
    local header_end = 0

    while true do
        local data, err = socket.read(obj.__tcp, 30000)
        if data then
            buffer = buffer .. data

            while true do
                if not headers_received then
                    header_end = buffer:find(crlf, 1, true)
                    if header_end then
                        headers_received = true
                        local headers_part = buffer:sub(1, header_end - 1)
                        local cl = headers_part:match(content_length_pattern)
                        content_length = cl and tonumber(cl) or 0
                    else
                        break
                    end
                end

                if headers_received then
                    local request_len = header_end + 3 + content_length

                    if #buffer >= request_len then
                        local request_string = buffer:sub(1, request_len)
                        buffer = buffer:sub(request_len + 1)

                        headers_received = false
                        content_length = 0
                        header_end = 0

                        local keep_alive = obj:process(request_string)
                        if not keep_alive then
                            obj:close()
                            return
                        end
                    else
                        break
                    end
                end
            end
        elseif err == "timeout" then
        elseif err == nil then
            logs:write("info", string.format("Client %s:%d closing", obj.host, obj.port))
            obj:close()
            return
        else
            logs:write("warning", string.format("Client %s:%d disconnect error: %s", obj.host, obj.port, err))
            obj:close()
            return
        end
    end
end

function client:process(request_string)
    local req, err = request.parse(request_string, self, self.__req)
    if not req then
        logs:write("error", string.format(
            'Parse error peer=%s:%d raw_bytes=%d raw="%s" error=%s',
            self.host, self.port, #request_string, logs:sanitize(request_string, 300), tostring(err)))
        if self.__res then
            self.__res:reset():status(400):send("Bad Request"):close_connection()
            socket.write(self.__tcp, self.__res:build())
        end
        return false
    end
    self.__req = req

    request_counter = request_counter + 1
    req.id = string.format("%d-%06x", logs.pid, request_counter % 0xffffff)
    local started = logs:monotonic()
    log_request_detail(req)

    local res = self.__res
    if not res then
        res = response:new()
        self.__res = res
    else
        res:reset()
    end

    local keep_alive = true
    local conn_header = req.headers["connection"]
    if conn_header then
        keep_alive = conn_header:lower() ~= "close"
    elseif req.request_line and req.request_line:find("HTTP/1.0", 1, true) then
        keep_alive = false
    end

    if not keep_alive then
        res:close_connection()
    end

    local middleware_success = self.__server.__middleware:run(req, res)
    if not middleware_success then
        logs:write("warning", string.format("Middleware execution failed id=%s peer=%s:%d method=%s path=%s",
            req.id or "-", self.host, self.port, req.method, req.path))
        res:status(500):send("Middleware Error"):close_connection()
        socket.write(self.__tcp, res:build())
        log_request(req, res, self, started)
        return false
    end

    if res.body == "" then
        local route_handler, params = self.__server.__router:find_route(req.method, req.path)
        if route_handler then
            req.params = params or {}

            local success, err_msg = pcall(route_handler, req, res, self)

            if not success then
                logs:write("error", string.format("Handler error id=%s peer=%s:%d method=%s path=%s error=%s",
                    req.id or "-", self.host, self.port, req.method, req.path, tostring(err_msg)))
                res:reset():status(500):send("<h1>500 - Internal Server Error</h1>"):close_connection()
            end
        else
            res:status(404):send("<h1>404 - Not Found</h1>")
        end
    end

    if self._ws_upgraded then
        log_request(req, res, self, started)
        return false
    end

    local response_data = res:build()
    socket.write(self.__tcp, response_data)

    log_request(req, res, self, started)

    if res.headers["Connection"] and res.headers["Connection"]:lower() == "close" then
        return false
    end

    return keep_alive
end

function client:new(server, client_tcp)
    local host, port = socket.getpeername(client_tcp)

    logs:write("info",
        string.format("HTTP new client connected %s:%d", host, port))

    local obj = server.__client_pool:get()
    obj.host     = host
    obj.port     = port
    obj.__server = server
    obj.__tcp    = client_tcp

    _client_obj = obj
    lunet.spawn(__client_listen)
end

function client:getpeername()
    return self.host, self.port
end

function client:close()
    self._ws_upgraded = false
    self.ws = nil

    if self.__server then
        self.__server.__client_pool:free(self)
        self.__server = nil
    end
    if self.__tcp then
        socket.close(self.__tcp)
        self.__tcp = nil
    end
end

local server   = {}
server.__index = server

function server:new()
    local obj = {
        host          = nil,
        port          = nil,
        running       = false,
        __tcp         = nil,
        __middleware  = middleware:new(),
        __router      = router:new(),
        __client_pool = pool:new(0, 0, client)
    }
    return setmetatable(obj, server)
end

function server:use(middleware_fn)
    self.__middleware:use(middleware_fn)
end

-- http requests
function server:get(path, handler)     self.__router:get(path, handler)     end
function server:post(path, handler)    self.__router:post(path, handler)    end
function server:put(path, handler)     self.__router:put(path, handler)     end
function server:delete(path, handler)  self.__router:delete(path, handler)  end
function server:patch(path, handler)   self.__router:patch(path, handler)   end
function server:head(path, handler)    self.__router:head(path, handler)    end
function server:options(path, handler) self.__router:options(path, handler) end
-- http routers
function server:group(prefix) return self.__router:group(prefix) end

function server:listen(host, port, reuse_port)
    host = host or "localhost"
    port = port or 8080

    self.host = host
    self.port = port

    lunet.spawn(function ()
        local tcp, err = socket.listen("tcp", host, port, reuse_port)
        if not tcp then
            local error_message = string.format("Failed TCP listen to %s:%d Error: %s", host, port, err)
            logs:write("error", error_message)
            error(error_message, 2)
        end
        self.__tcp = tcp

        do
            local listen_message = string.format("HTTP server listen to http://%s:%d", host, port)
            logs:write("info", listen_message)
            print(listen_message)
        end

        self.running = true
        while self.running do
            local client_tcp = socket.accept(tcp)
            if client_tcp then
                client:new(self, client_tcp)
            end
        end
    end)
end

function server:close()
    if not self.running then
        return
    end

    self.running = false

    if self.__client_pool then
        for i = #self.__client_pool.items, 1, -1 do
            local obj = self.__client_pool.items[i]
            obj:close()
        end
    end

    if self.__tcp then
        socket.close(self.__tcp)
        self.__tcp = nil
    end

    logs:write("info", string.format("HTTP server %s:%d closed", self.host or "unknown", self.port or "unknown"))
end

return server