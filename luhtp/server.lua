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
    local query = redact_query(req.query_string)

    local level = "info"
    if res.status_code >= 500 then
        level = "error"
    elseif res.status_code >= 400 then
        level = "warning"
    end

    logs:event(level, "http.request", {
        id = req.id,
        peer = string.format("%s:%d", client.host or "unknown", client.port or 0),
        method = req.method,
        path = logs:sanitize(req.path, 512),
        query = logs:sanitize(query, 512),
        status = res.status_code,
        bytes = #(res.body or ""),
        body_bytes = req.body and #req.body or 0,
        duration_ms = elapsed,
        user_agent = logs:sanitize(req.headers["user-agent"], 200),
        origin = logs:sanitize(req.headers["origin"], 200),
        referer = logs:sanitize(req.headers["referer"], 200),
        forwarded = logs:sanitize(req.headers["x-forwarded-for"] or req.headers["x-real-ip"], 200)
    })
end

local function log_request_detail(req)
    logs:debug_event("http.request.detail", {
        id = req.id,
        content_type = logs:sanitize(req.headers["content-type"], 120),
        content_length = logs:sanitize(req.headers["content-length"], 32),
        accept = logs:sanitize(req.headers["accept"], 120),
        connection = logs:sanitize(req.headers["connection"], 32),
        raw_bytes = #(req.raw or "")
    })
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
            logs:info_event("http.client.closed", { host = obj.host, port = obj.port })
            obj:close()
            return
        else
            logs:warn_event("http.client.disconnect_error", {
                host = obj.host,
                port = obj.port,
                error = err
            })
            obj:close()
            return
        end
    end
end

function client:process(request_string)
    local req, err = request.parse(request_string, self, self.__req)
    if not req then
        logs:error_event("http.request.parse_failed", {
            host = self.host,
            port = self.port,
            raw_bytes = #request_string,
            raw = logs:sanitize(request_string, 300),
            error = err
        })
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
        logs:warn_event("http.middleware.failed", {
            id = req.id,
            host = self.host,
            port = self.port,
            method = req.method,
            path = req.path
        })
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
                logs:error_event("http.handler.failed", {
                    id = req.id,
                    host = self.host,
                    port = self.port,
                    method = req.method,
                    path = req.path,
                    error = err_msg
                })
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

    logs:info_event("http.client.connected", { host = host, port = port })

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

    if self.__tcp then
        socket.close(self.__tcp)
        self.__tcp = nil
    end
    if self.__server then
        self.__server.__client_pool:free(self)
        self.__server = nil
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
            logs:error_event("http.server.listen_failed", {
                host = host,
                port = port,
                error = err
            })
            error(error_message, 2)
        end
        self.__tcp = tcp

        do
            local listen_message = string.format("HTTP server listen to http://%s:%d", host, port)
            logs:info_event("http.server.listening", {
                host = host,
                port = port,
                url = string.format("http://%s:%d", host, port)
            })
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

    logs:info_event("http.server.closed", {
        host = self.host or "unknown",
        port = self.port or "unknown"
    })
end

return server