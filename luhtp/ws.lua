local socket = require("lunet.socket")
local frame  = require("ws_frame")
local tools  = require("ws_tools")
local logs   = require("luhtp.logs")
local pool   = require("luhtp.pool")

local ws = {}
ws.__index = ws

ws.CONTINUATION = frame.CONTINUATION or 0
ws.TEXT         = frame.TEXT         or 1
ws.BINARY       = frame.BINARY       or 2
ws.CLOSE        = frame.CLOSE        or 8
ws.PING         = frame.PING         or 9
ws.PONG         = frame.PONG         or 10

ws.decode_close = frame.decode_close
ws.encode_close = frame.encode_close

local ws_pool = pool:new(0, 14, ws)
local list_pool = pool:new(4, 0)

function ws:_push_queue(opcode, message)
    self._q_tail = self._q_tail + 1
    self._q_opcodes[self._q_tail] = opcode
    self._q_messages[self._q_tail] = message
end

function ws:_pop_queue()
    if self._q_head > self._q_tail then
        self._q_head = 1
        self._q_tail = 0
        return nil, nil
    end

    local opcode = self._q_opcodes[self._q_head]
    local message = self._q_messages[self._q_head]

    self._q_messages[self._q_head] = nil

    self._q_head = self._q_head + 1
    if self._q_head > self._q_tail then
        self._q_head = 1
        self._q_tail = 0
    end

    return opcode, message
end

local function write_frame(self, opcode, message, wait)
    if self.closed then return false, "Closed" end

    local encoded = frame.encode(tostring(message), opcode, false, true)
    local err = socket.write(self._tcp, encoded, wait)
    if err then
        logs:write("warning", string.format("WebSocket send error to %s:%d: %s", self.host or "unknown", self.port or 0, tostring(err)))
        self.closed = true
        socket.close(self._tcp)
        return false, err
    end
    return true
end

function ws:write(opcode, message)
    return write_frame(self, opcode, message, false)
end

function ws:send(opcode, message)
    return write_frame(self, opcode, message, true)
end

function ws:wreceive(delay)
    while true do
        local opcode, data = self:receive(delay)
        if opcode or data ~= "timeout" then
            return opcode, data
        end
    end
end

function ws:receive(timeout)
    if self.closed then return nil, "Closed" end

    if self._q_head <= self._q_tail then
        return self:_pop_queue()
    end

    while not self.closed do
        local data, err = socket.read(self._tcp, timeout or 1000)

        if err == "timeout" then
            return nil, err
        end

        if self.closed then
            return nil, "Closed"
        end

        if not data or err then
            if err then
                logs:write("warning", string.format("WebSocket read error from %s:%d: %s", self.host, self.port, tostring(err)))
            else
                logs:write("info", string.format("WebSocket connection closed by peer %s:%d", self.host, self.port))
            end
            self.closed = true
            return nil, err or "Connection closed"
        end

        self._buf = self._buf .. data

        if #self._buf > self.max_message_size then
            logs:write("warning", string.format("WebSocket error from %s:%d: Message buffer limit exceeded (%d bytes)", self.host, self.port, #self._buf))
            self:close(1009, "Message too big")
            return nil, "Message too big"
        end

        local got_frames = false

        while true do
            local payload, fin, opcode, rest = frame.decode(self._buf)
            if payload == nil then
                break
            end
            self._buf = rest or ""

            if opcode == ws.CONTINUATION then
                if self._frag_buf then
                    if #self._frag_buf + #payload > self.max_message_size then
                        self:close(1009, "Fragmented message too big")
                        return nil, "Fragmented message too big"
                    end
                    self._frag_buf = self._frag_buf .. payload
                    if fin then
                        self:_push_queue(self._frag_opcode, self._frag_buf)
                        self._frag_buf    = nil
                        self._frag_opcode = nil
                        got_frames = true
                    end
                else
                    logs:write("warning", string.format("WebSocket protocol error from %s:%d: Unexpected continuation frame", self.host, self.port))
                    self.closed = true
                    return nil, "Unexpected continuation frame"
                end
            else
                if not fin then
                    self._frag_buf    = payload
                    self._frag_opcode = opcode
                else
                    self:_push_queue(opcode, payload)
                    got_frames = true
                end
            end
        end

        if got_frames then
            return self:_pop_queue()
        end
    end

    return nil, "Closed"
end

function ws:close(code, reason)
    if self.closed then return end
    self.closed = true
    code = code or 1000
    reason = reason or ""

    logs:write("info", string.format("Closing WebSocket connection for %s:%d [code=%d, reason=%s]", self.host or "unknown", self.port or 0, code, reason))

    local data    = frame.encode_close(code, reason)
    local encoded = frame.encode(data, ws.CLOSE, false, true)

    local tcp = self._tcp

    local err = socket.write(tcp, encoded, false)
    if err then
        socket.close(tcp)
        return
    end

    local started = socket.read(tcp, 1000, function()
        socket.close(tcp)
    end)
    if not started then
        socket.close(tcp)
    end
end

function ws:free()
    self._tcp = nil
    self._buf = ""
    self._frag_buf = nil
    self._frag_opcode = nil

    if self._q_messages then
        table.clear(self._q_messages)
    end

    ws_pool:free(self)
end

local function is_ws_request(req)
    local upgrade    = req.headers["upgrade"]    or ""
    local connection = req.headers["connection"] or ""
    return upgrade:lower() == "websocket"
        and connection:lower():find("upgrade") ~= nil
        and req.headers["sec-websocket-key"]   ~= nil
end

local function parse_client_protocols(req)
    local header = req.headers["sec-websocket-protocol"]
    if not header then return nil end

    local list = list_pool:get()
    local idx = 1
    for proto in header:gmatch("[^,%s]+") do
        list[idx] = proto
        idx = idx + 1
    end
    return list
end

local function negotiate_protocol(client_protocols, server_protocols)
    if not client_protocols then return nil end

    local chosen = nil
    if not server_protocols or #server_protocols == 0 then
        chosen = client_protocols[1]
    else
        for _, sp in ipairs(server_protocols) do
            for _, cp in ipairs(client_protocols) do
                if sp == cp then
                    chosen = sp
                    break
                end
            end
            if chosen then break end
        end
    end

    list_pool:free(client_protocols)
    return chosen
end

local MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
local function handshake_response(req, chosen_protocol)
    local key    = req.headers["sec-websocket-key"]
    local accept = tools.base64.encode(tools.sha1(key .. MAGIC))

    if chosen_protocol then
        return string.format(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\n\r\n",
            accept, chosen_protocol
        )
    end

    return string.format(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
        accept
    )
end

local function upgrade(req, client_data, opts)
    opts = opts or {}

    if not is_ws_request(req) then
        logs:write("warning", string.format("WebSocket upgrade failed from %s:%d: Not a WebSocket request", client_data.host, client_data.port))
        return nil, nil, "Not a WebSocket request"
    end

    local key = req.headers["sec-websocket-key"]
    if not key or #key ~= 24 then
        logs:write("warning", string.format("WebSocket upgrade failed from %s:%d: Invalid WebSocket key length", client_data.host, client_data.port))
        return nil, nil, "Invalid WebSocket key"
    end

    local client_protocols = parse_client_protocols(req)
    local chosen = negotiate_protocol(client_protocols, opts.protocols)

    if opts.require_protocol and not chosen then
        logs:write("warning", string.format("WebSocket upgrade failed from %s:%d: No matching subprotocol found", client_data.host, client_data.port))
        return nil, nil, "No matching subprotocol"
    end

    local tcp = client_data.tcp or client_data.__tcp
    local werr = socket.write(tcp, handshake_response(req, chosen))
    if werr then
        logs:write("warning", string.format("WebSocket handshake write failed for %s:%d: %s", client_data.host, client_data.port, tostring(werr)))
        return nil, nil, werr
    end

    local instance = ws_pool:get()

    instance._tcp             = tcp
    instance.host             = client_data.host
    instance.port             = client_data.port

    if not instance._q_opcodes then instance._q_opcodes = {} end
    if not instance._q_messages then instance._q_messages = {} end

    instance._q_head          = 1
    instance._q_tail          = 0
    instance._buf             = ""
    instance.closed           = false
    instance.protocol         = chosen
    instance._frag_buf        = nil
    instance._frag_opcode     = nil
    instance.max_message_size = opts.max_message_size or (4 * 1024 * 1024)

    client_data.ws = instance
    client_data._ws_upgraded = true

    logs:write("info", string.format("WebSocket handshake completed successfully for %s:%d [protocol=%s]", instance.host, instance.port, tostring(chosen or "none")))

    return instance, chosen
end

ws.upgrade       = upgrade
ws.is_ws_request = is_ws_request

return ws