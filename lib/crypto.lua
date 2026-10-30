local bit = require("bit")

local crypto = {}

local band, bxor, bnot, bor = bit.band, bit.bxor, bit.bnot, bit.bor
local lshift, rshift = bit.lshift, bit.rshift
local tohex = bit.tohex

local function rotr(x, n)
    return bor(rshift(x, n), band(lshift(x, 32 - n), 0xFFFFFFFF))
end

local K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
}

local h_init = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}

local chunk_buf = {}

function crypto.sha256_raw(data)
    local h = {h_init[1], h_init[2], h_init[3], h_init[4], h_init[5], h_init[6], h_init[7], h_init[8]}

    local len = #data
    local bit_len = len * 8

    local pad_len = (55 - len) % 64
    local padded
    if pad_len > 0 then
        padded = data .. "\x80" .. string.rep("\0", pad_len) ..
            string.char(0, 0, 0, 0,
                (rshift(bit_len, 24) % 256), (rshift(bit_len, 16) % 256),
                (rshift(bit_len, 8) % 256), (bit_len % 256))
    else
        padded = data .. "\x80" ..
            string.char(0, 0, 0, 0,
                (rshift(bit_len, 24) % 256), (rshift(bit_len, 16) % 256),
                (rshift(bit_len, 8) % 256), (bit_len % 256))
    end

    local w = {}
    local byte = string.byte

    for chunk_start = 1, #padded, 64 do
        for i = 0, 15 do
            local o = chunk_start + i * 4
            w[i] = lshift(byte(padded, o), 24) + lshift(byte(padded, o + 1), 16) +
                lshift(byte(padded, o + 2), 8) + byte(padded, o + 3)
        end

        for i = 16, 63 do
            local x = w[i - 15]
            local y = w[i - 2]
            local s0 = bxor(bxor(rotr(x, 7), rotr(x, 18)), rshift(x, 3))
            local s1 = bxor(bxor(rotr(y, 17), rotr(y, 19)), rshift(y, 10))
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) % 4294967296
        end

        local a, b, c, d, e, f, g, hv =
            h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8]

        for i = 0, 63 do
            local s1 = bxor(bxor(rotr(e, 6), rotr(e, 11)), rotr(e, 25))
            local ch = bxor(band(e, f), band(bnot(e), g))
            local temp1 = (hv + s1 + ch + K[i + 1] + w[i]) % 4294967296
            local s0 = bxor(bxor(rotr(a, 2), rotr(a, 13)), rotr(a, 22))
            local maj = bxor(bxor(band(a, b), band(a, c)), band(b, c))
            local temp2 = (s0 + maj) % 4294967296

            hv = g
            g = f
            f = e
            e = (d + temp1) % 4294967296
            d = c
            c = b
            b = a
            a = (temp1 + temp2) % 4294967296
        end

        h[1] = (h[1] + a) % 4294967296
        h[2] = (h[2] + b) % 4294967296
        h[3] = (h[3] + c) % 4294967296
        h[4] = (h[4] + d) % 4294967296
        h[5] = (h[5] + e) % 4294967296
        h[6] = (h[6] + f) % 4294967296
        h[7] = (h[7] + g) % 4294967296
        h[8] = (h[8] + hv) % 4294967296
    end

    local raw = {}
    for i = 1, 8 do
        raw[i] = string.char(
            rshift(h[i], 24) % 256, rshift(h[i], 16) % 256,
            rshift(h[i], 8) % 256, h[i] % 256)
        chunk_buf[i] = tohex(h[i], 8)
    end
    return table.concat(chunk_buf), table.concat(raw)
end

function crypto.sha256(data)
    return (crypto.sha256_raw(data))
end

function crypto.hmac(secret, message)
    local block_size = 64

    local key = secret
    if #key > block_size then
        key = select(2, crypto.sha256_raw(key))
    end
    key = key .. string.rep("\0", block_size - #key)

    local o_pad = {}
    local i_pad = {}
    for i = 1, block_size do
        local b = key:byte(i)
        o_pad[i] = string.char(bxor(b, 0x5c))
        i_pad[i] = string.char(bxor(b, 0x36))
    end

    local _, inner = crypto.sha256_raw(table.concat(i_pad) .. message)
    return crypto.sha256(table.concat(o_pad) .. inner)
end

return crypto
