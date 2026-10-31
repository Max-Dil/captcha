local ffi = require("ffi")
local bit = require("bit")
local crypto = require("lib.crypto")

local band, bor, bxor, bnot, lshift, rshift = bit.band, bit.bor, bit.bxor, bit.bnot, bit.lshift, bit.rshift
local floor, sqrt, sin, cos, min, max, pi = math.floor, math.sqrt, math.sin, math.cos, math.min, math.max, math.pi
local sbyte, schar, srep, sfmt, ssub, concat = string.byte, string.char, string.rep, string.format, string.sub, table.concat

local captcha = {}
captcha.__index = captcha

local chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

local urandom = io.open("/dev/urandom", "rb")

local function random_bytes(n)
    if not urandom then return nil end
    local data = urandom:read(n)
    if not data or #data ~= n then return nil end
    return data
end

local hex = {}
for i = 0, 255 do hex[i] = sfmt("%02x", i) end

local function to_hex(s)
    local t = {}
    for i = 1, #s do t[i] = hex[sbyte(s, i)] end
    return concat(t)
end

local function generate_token()
    local b = random_bytes(32)
    if not b then return nil end
    return to_hex(b)
end

local function generate_text(len)
    local b = random_bytes(len)
    if not b then return nil end
    local t = {}
    for i = 1, len do
        local k = band(sbyte(b, i), 31) + 1
        t[i] = ssub(chars, k, k)
    end
    return concat(t)
end

local function eq(a, b)
    if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then return false end
    local d = 0
    for i = 1, #a do d = bor(d, bxor(sbyte(a, i), sbyte(b, i))) end
    return d == 0
end

local function hmac_keys(secret)
    local key = secret
    if #key > 64 then key = crypto.sha256(key) end
    key = key .. srep("\0", 64 - #key)
    local o, i = {}, {}
    for k = 1, 64 do
        local b = sbyte(key, k)
        o[k] = schar(bxor(b, 0x5c))
        i[k] = schar(bxor(b, 0x36))
    end
    return concat(o), concat(i)
end

local rs = 2463534242

local function seed_rng()
    local b = random_bytes(4)
    local s
    if b then
        s = sbyte(b, 1) + lshift(sbyte(b, 2), 8) + lshift(sbyte(b, 3), 16) + lshift(sbyte(b, 4), 24)
    else
        s = os.time()
    end
    if s == 0 then s = 2463534242 end
    rs = s
end

local function rnd()
    local x = rs
    x = bxor(x, lshift(x, 13))
    x = bxor(x, rshift(x, 17))
    x = bxor(x, lshift(x, 5))
    rs = x
    return band(x, 0x7fffffff) * (1 / 2147483648)
end

local function rr(a, b) return a + (b - a) * rnd() end
local function ri(n) return floor(rnd() * n) end
local function cl(v) return v < 0 and 0 or v > 255 and 255 or v end

local raw_glyphs = {
    A = { "093069", "1656" },
    B = { "0009", "004051534404", "044465684909" },
    C = { "625140201103061829495867" },
    D = { "003051636658390900" },
    E = { "60000969", "0444" },
    F = { "600009", "0444" },
    G = { "6251402011030618294958676535" },
    H = { "0009", "6069", "0464" },
    J = { "606658391806" },
    K = { "0009", "6005", "2469" },
    L = { "000969" },
    M = { "0900356069" },
    N = { "09006960" },
    P = { "0009", "004061634505" },
    Q = { "3011030618395866635130", "4669" },
    R = { "0009", "004061634505", "3569" },
    S = { "61501002145567591908" },
    T = { "0060", "3039" },
    U = { "00061839586660" },
    V = { "003960" },
    W = { "0019345960" },
    X = { "0069", "6009" },
    Y = { "003460", "3439" },
    Z = { "00600969" },
    ["2"] = { "021120405163550969" },
    ["3"] = { "01104051634424", "446668491908" },
    ["4"] = { "49400666" },
    ["5"] = { "601005345567592908" },
    ["6"] = { "5020030719496766441406" },
    ["7"] = { "006029" },
    ["8"] = { "30111334535130", "341507193959675534" },
    ["9"] = { "1949666250200203255563" },
}

local glyphs = {}
for ch, def in pairs(raw_glyphs) do
    local g = {}
    for k = 1, #def do
        local s, p = def[k], {}
        for j = 1, #s do p[j] = sbyte(s, j) - 48 end
        g[k] = p
    end
    glyphs[ch] = g
end

local palette = {
    { 28, 40, 72 }, { 104, 32, 140 }, { 166, 30, 36 }, { 16, 112, 96 }, { 30, 92, 168 },
    { 188, 80, 18 }, { 60, 64, 40 }, { 138, 18, 78 }, { 20, 20, 20 }
}
local np = #palette

local zlib
pcall(ffi.cdef, [[
int compress2(uint8_t *dest, unsigned long *destLen, const uint8_t *source, unsigned long sourceLen, int level);
unsigned long compressBound(unsigned long sourceLen);
]])
for _, name in ipairs({ "z", "libz.so.1" }) do
    local ok, lib = pcall(ffi.load, name)
    if ok then
        zlib = lib
        break
    end
end

local crctab = ffi.new("int32_t[256]")
for i = 0, 255 do
    local c = i
    for _ = 1, 8 do
        if band(c, 1) == 1 then c = bxor(rshift(c, 1), 0xEDB88320) else c = rshift(c, 1) end
    end
    crctab[i] = c
end

local function crc32(c, p, n)
    for i = 0, n - 1 do
        c = bxor(crctab[band(bxor(c, p[i]), 255)], rshift(c, 8))
    end
    return c
end

local function u32(n)
    return schar(band(rshift(n, 24), 255), band(rshift(n, 16), 255), band(rshift(n, 8), 255), band(n, 255))
end

local function chunk(kind, data)
    local c = crc32(-1, ffi.cast("const uint8_t*", kind), 4)
    c = crc32(c, ffi.cast("const uint8_t*", data), #data)
    return u32(#data) .. kind .. data .. u32(bnot(c))
end

local function adler32(buf, n)
    local a, b, i = 1, 0, 0
    while i < n do
        local e = min(i + 5552, n)
        while i < e do
            a = a + buf[i]
            b = b + a
            i = i + 1
        end
        a = a % 65521
        b = b % 65521
    end
    return b * 65536 + a
end

local function stored_deflate(buf, n)
    local t, k, p = { "\120\1" }, 2, 0
    while p < n do
        local len = min(65535, n - p)
        local nl = bnot(len)
        t[k] = schar(p + len >= n and 1 or 0, band(len, 255), rshift(len, 8), band(nl, 255), band(rshift(nl, 8), 255))
        t[k + 1] = ffi.string(buf + p, len)
        k = k + 2
        p = p + len
    end
    t[k] = u32(adler32(buf, n))
    return concat(t)
end

local function new_png(W, H)
    local stride = W * 3
    local n = H * (stride + 1)
    local rawbuf = ffi.new("uint8_t[?]", n)
    local cap = zlib and tonumber(zlib.compressBound(n)) or 0
    local out = zlib and ffi.new("uint8_t[?]", cap) or nil
    local olen = ffi.new("unsigned long[1]")
    local head = "\137PNG\r\n\26\n" .. chunk("IHDR", u32(W) .. u32(H) .. "\8\2\0\0\0")
    local tail = chunk("IEND", "")
    return function(img)
        for y = 0, H - 1 do
            ffi.copy(rawbuf + y * (stride + 1) + 1, img + y * stride, stride)
        end
        local z
        if zlib then
            olen[0] = cap
            if zlib.compress2(out, olen, rawbuf, n, 6) == 0 then
                z = ffi.string(out, tonumber(olen[0]))
            end
        end
        z = z or stored_deflate(rawbuf, n)
        return head .. chunk("IDAT", z) .. tail
    end
end

local b64 = {}
do
    local s = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for i = 0, 63 do b64[i] = sbyte(s, i + 1) end
end

function captcha.base64(s)
    local n = #s
    local out = ffi.new("uint8_t[?]", floor((n + 2) / 3) * 4)
    local p = ffi.cast("const uint8_t*", s)
    local o = 0
    for i = 0, n - 3, 3 do
        local v = lshift(p[i], 16) + lshift(p[i + 1], 8) + p[i + 2]
        out[o] = b64[rshift(v, 18)]
        out[o + 1] = b64[band(rshift(v, 12), 63)]
        out[o + 2] = b64[band(rshift(v, 6), 63)]
        out[o + 3] = b64[band(v, 63)]
        o = o + 4
    end
    local rem = n % 3
    if rem > 0 then
        local i = n - rem
        local v = lshift(p[i], 16) + (rem == 2 and lshift(p[i + 1], 8) or 0)
        out[o] = b64[rshift(v, 18)]
        out[o + 1] = b64[band(rshift(v, 12), 63)]
        out[o + 2] = rem == 2 and b64[band(rshift(v, 6), 63)] or 61
        out[o + 3] = 61
        o = o + 4
    end
    return ffi.string(out, o)
end

local function new_renderer(len)
    local W, H = 44 + len * 34, 100
    local N = W * H
    local img = ffi.new("uint8_t[?]", N * 3)
    local cov = ffi.new("uint8_t[?]", N)
    local cov2 = ffi.new("uint8_t[?]", N)
    local cid = ffi.new("uint8_t[?]", N)
    local cid2 = ffi.new("uint8_t[?]", N)
    local shd = ffi.new("uint8_t[?]", N)
    local tmp = ffi.new("uint8_t[?]", N)
    local dxs = ffi.new("double[?]", H)
    local dys = ffi.new("double[?]", W)
    local encode = new_png(W, H)
    local pr, pg, pb = {}, {}, {}

    local function stroke(id, x1, y1, x2, y2, rad)
        local dx, dy = x2 - x1, y2 - y1
        local l2 = dx * dx + dy * dy
        local il2 = l2 > 0 and 1 / l2 or 0
        local rm = rad + 1
        local xa, xb = max(0, floor(min(x1, x2) - rm)), min(W - 1, floor(max(x1, x2) + rm))
        local ya, yb = max(0, floor(min(y1, y2) - rm)), min(H - 1, floor(max(y1, y2) + rm))
        for y = ya, yb do
            local py = y + 0.5 - y1
            local row = y * W
            for x = xa, xb do
                local px = x + 0.5 - x1
                local t = (px * dx + py * dy) * il2
                t = t < 0 and 0 or t > 1 and 1 or t
                local ex, ey = px - t * dx, py - t * dy
                local c = (rad + 0.5 - sqrt(ex * ex + ey * ey)) * 255
                if c > 0 then
                    if c > 255 then c = 255 end
                    local i = row + x
                    if c >= cov[i] then
                        cov[i] = c
                        cid[i] = id
                    end
                end
            end
        end
    end

    local function line(x1, y1, x2, y2, rad, r, g, b, a)
        local dx, dy = x2 - x1, y2 - y1
        local l2 = dx * dx + dy * dy
        local il2 = l2 > 0 and 1 / l2 or 0
        local rm = rad + 1
        local xa, xb = max(0, floor(min(x1, x2) - rm)), min(W - 1, floor(max(x1, x2) + rm))
        local ya, yb = max(0, floor(min(y1, y2) - rm)), min(H - 1, floor(max(y1, y2) + rm))
        for y = ya, yb do
            local py = y + 0.5 - y1
            for x = xa, xb do
                local px = x + 0.5 - x1
                local t = (px * dx + py * dy) * il2
                t = t < 0 and 0 or t > 1 and 1 or t
                local ex, ey = px - t * dx, py - t * dy
                local c = rad + 0.5 - sqrt(ex * ex + ey * ey)
                if c > 0 then
                    if c > 1 then c = 1 end
                    c = c * a
                    local p = (y * W + x) * 3
                    local v0, v1, v2 = img[p], img[p + 1], img[p + 2]
                    img[p] = v0 + (r - v0) * c
                    img[p + 1] = v1 + (g - v1) * c
                    img[p + 2] = v2 + (b - v2) * c
                end
            end
        end
    end

    local function curve(x1, y1, cx, cy, x2, y2, rad, r, g, b, a, n)
        local px, py = x1, y1
        for s = 1, n do
            local t = s / n
            local u = 1 - t
            local x = u * u * x1 + 2 * u * t * cx + t * t * x2
            local y = u * u * y1 + 2 * u * t * cy + t * t * y2
            line(px, py, x, y, rad, r, g, b, a)
            px, py = x, y
        end
    end

    local function background()
        local r1, g1, b1 = 205 + ri(46), 205 + ri(46), 205 + ri(46)
        local r2, g2, b2 = 190 + ri(66), 190 + ri(66), 190 + ri(66)
        local ax, ay, bx, by = rr(0, W), rr(0, H), rr(0, W), rr(0, H)
        local f1, f2, f3, f4, f5 = rr(0.22, 0.5), rr(0.22, 0.5), rr(0.05, 0.12), rr(0.04, 0.1), rr(0.3, 0.6)
        local th = rr(0, pi)
        local ct, st = cos(th), sin(th)
        local ph = rr(0, 6.28)
        for y = 0, H - 1 do
            for x = 0, W - 1 do
                local k = x / W * 0.6 + y / H * 0.4
                local dx1, dy1, dx2, dy2 = x - ax, y - ay, x - bx, y - by
                local m = 1
                    + 0.07 * sin(sqrt(dx1 * dx1 + dy1 * dy1) * f1)
                    + 0.06 * sin(sqrt(dx2 * dx2 + dy2 * dy2) * f2)
                    + 0.05 * sin((x * ct + y * st) * f5)
                    + 0.05 * sin(x * f3 + 3 * sin(y * f4 + ph))
                local p = (y * W + x) * 3
                img[p] = cl((r1 + (r2 - r1) * k) * m)
                img[p + 1] = cl((g1 + (g2 - g1) * k) * m)
                img[p + 2] = cl((b1 + (b2 - b1) * k) * m)
            end
        end
    end

    local function draw_glyph(g, id, cx, cy, sx, sy, rot, skew, th)
        local cr, sr = cos(rot), sin(rot)
        for k = 1, #g do
            local p = g[k]
            local px, py
            for j = 1, #p, 2 do
                local u = (p[j] - 3 + rr(-0.18, 0.18)) * sx
                local v = (p[j + 1] - 4.5 + rr(-0.18, 0.18)) * sy
                u = u + v * skew
                local x = cx + u * cr - v * sr
                local y = cy + u * sr + v * cr
                if px then stroke(id, px, py, x, y, th * rr(0.92, 1.08)) end
                px, py = x, y
            end
        end
    end

    local function warp()
        local a1, a2 = rr(1.6, 2.8), rr(0.6, 1.4)
        local k1, k2 = 6.2832 / rr(45, 85), 6.2832 / rr(18, 34)
        local p1, p2 = rr(0, 6.28), rr(0, 6.28)
        for y = 0, H - 1 do dxs[y] = a1 * sin(y * k1 + p1) + a2 * sin(y * k2 + p2) end
        local b1, b2 = rr(1.6, 2.8), rr(0.6, 1.4)
        local l1, l2 = 6.2832 / rr(60, 110), 6.2832 / rr(25, 45)
        local q1, q2 = rr(0, 6.28), rr(0, 6.28)
        for x = 0, W - 1 do dys[x] = b1 * sin(x * l1 + q1) + b2 * sin(x * l2 + q2) end
        for y = 0, H - 1 do
            local row = y * W
            local ox = dxs[y]
            for x = 0, W - 1 do
                local sx, sy = x + ox, y + dys[x]
                local x0, y0 = floor(sx), floor(sy)
                local o = row + x
                if x0 >= 0 and y0 >= 0 and x0 < W - 1 and y0 < H - 1 then
                    local fx, fy = sx - x0, sy - y0
                    local i = y0 * W + x0
                    cov2[o] = (cov[i] * (1 - fx) + cov[i + 1] * fx) * (1 - fy)
                        + (cov[i + W] * (1 - fx) + cov[i + W + 1] * fx) * fy
                    local j, m = i, cov[i]
                    if cov[i + 1] > m then j, m = i + 1, cov[i + 1] end
                    if cov[i + W] > m then j, m = i + W, cov[i + W] end
                    if cov[i + W + 1] > m then j = i + W + 1 end
                    cid2[o] = cid[j]
                else
                    cov2[o] = 0
                end
            end
        end
    end

    local function blur(src, dst, r)
        local d = 1 / (2 * r + 1)
        for y = 0, H - 1 do
            local o = y * W
            for x = 0, W - 1 do
                local s = 0
                for k = max(0, x - r), min(W - 1, x + r) do s = s + src[o + k] end
                tmp[o + x] = s * d
            end
        end
        for y = 0, H - 1 do
            for x = 0, W - 1 do
                local s = 0
                for k = max(0, y - r), min(H - 1, y + r) do s = s + tmp[k * W + x] end
                dst[y * W + x] = s * d
            end
        end
    end

    local function composite()
        local sdx, sdy = ri(3) + 3, ri(3) + 3
        if rnd() < 0.5 then sdx = -sdx end
        for y = 0, H - 1 do
            local yy = y - sdy
            for x = 0, W - 1 do
                local i = y * W + x
                local p = i * 3
                local r, g, b = img[p], img[p + 1], img[p + 2]
                local xx = x - sdx
                if xx >= 0 and xx < W and yy >= 0 and yy < H then
                    local s = shd[yy * W + xx]
                    if s > 0 then
                        local k = 1 - s * 0.0025
                        r, g, b = r * k, g * k, b * k
                    end
                end
                local c = cov2[i]
                if c > 0 then
                    local id = cid2[i]
                    local e = (x > 0 and y > 0) and (c - cov2[i - W - 1]) or 0
                    local sh = 0.78 + 0.35 * (1 - y / H) + e * 0.0022 + 0.09 * sin(x * 0.7 + y * 1.1)
                    local a = c * 0.0039
                    r = r + (pr[id] * sh - r) * a
                    g = g + (pg[id] * sh - g) * a
                    b = b + (pb[id] * sh - b) * a
                end
                img[p] = cl(r)
                img[p + 1] = cl(g)
                img[p + 2] = cl(b)
            end
        end
    end

    return function(text)
        seed_rng()
        ffi.fill(cov, N)
        background()

        for _ = 1, 6 + ri(4) do
            local c = palette[ri(np) + 1]
            curve(rr(-10, W + 10), rr(-10, H + 10), rr(0, W), rr(-30, H + 30), rr(-10, W + 10), rr(-10, H + 10),
                rr(0.8, 1.6), c[1], c[2], c[3], rr(0.2, 0.35), 28)
        end
        for _ = 1, 4 + ri(3) do
            local c = palette[ri(np) + 1]
            local cx, cy, rad = rr(0, W), rr(0, H), rr(10, 38)
            local a0 = rr(0, 6.28)
            local px, py = cx + cos(a0) * rad, cy + sin(a0) * rad
            for s = 1, 32 do
                local a = a0 + s * 0.2
                local x, y = cx + cos(a) * rad, cy + sin(a) * rad
                line(px, py, x, y, rr(0.6, 1), c[1], c[2], c[3], 0.25)
                px, py = x, y
            end
        end
        for _ = 1, 10 do
            local c = palette[ri(np) + 1]
            local x, y = rr(0, W), rr(0, H)
            line(x, y, x, y, rr(5, 15), c[1], c[2], c[3], rr(0.08, 0.2))
        end

        local pitch = (W - 44) / len
        for i = 1, len do
            local c = palette[ri(np) + 1]
            pr[i], pg[i], pb[i] = c[1], c[2], c[3]
            local f = rr(0.9, 1.12)
            draw_glyph(glyphs[ssub(text, i, i)], i, 22 + (i - 0.5) * pitch + rr(-3, 3), H * 0.5 + rr(-6, 6),
                rr(4.2, 5.0) * f, rr(5.6, 6.3) * f, rr(-0.25, 0.25), rr(-0.2, 0.2), rr(2.2, 2.9))
        end

        warp()
        blur(cov2, shd, 3)
        composite()

        for _ = 1, 2 do
            local c = palette[ri(np) + 1]
            local y0, amp = rr(H * 0.25, H * 0.75), rr(5, 14)
            local fq, fq2 = 6.2832 / rr(50, 110), 6.2832 / rr(20, 40)
            local ph, ph2 = rr(0, 6.28), rr(0, 6.28)
            local rad = rr(0.9, 1.3)
            local px, py = 0, y0 + amp * sin(ph) + 3 * sin(ph2)
            for x = 6, W + 6, 6 do
                local y = y0 + amp * sin(x * fq + ph) + 3 * sin(x * fq2 + ph2)
                line(px, py, x, y, rad, c[1], c[2], c[3], 0.6)
                px, py = x, y
            end
        end
        for _ = 1, 3 do
            local c = palette[ri(np) + 1]
            curve(rr(0, W), rr(0, H), rr(0, W), rr(0, H), rr(0, W), rr(0, H),
                rr(1, 1.6), c[1], c[2], c[3], 0.55, 24)
        end
        for _ = 1, 1 do
            local v = 225 + ri(31)
            curve(rr(0, W), rr(10, H - 10), rr(0, W), rr(0, H), rr(0, W), rr(10, H - 10),
                rr(1, 1.6), v, v, v, 0.9, 20)
        end
        for _ = 1, 45 do
            local c = palette[ri(np) + 1]
            local x, y = rr(0, W), rr(0, H)
            line(x, y, x, y, rr(1, 2.4), c[1], c[2], c[3], rr(0.3, 0.55))
        end

        for p = 0, N * 3 - 3, 3 do
            local n = (rnd() - 0.5) * 24
            local s = rnd()
            if s < 0.006 then
                img[p], img[p + 1], img[p + 2] = 25, 25, 25
            elseif s > 0.994 then
                img[p], img[p + 1], img[p + 2] = 240, 240, 240
            else
                img[p] = cl(img[p] + n)
                img[p + 1] = cl(img[p + 1] + n)
                img[p + 2] = cl(img[p + 2] + n)
            end
        end

        return encode(img)
    end
end

local renderers = {}

local function get_renderer(len)
    local r = renderers[len]
    if not r then
        r = new_renderer(len)
        renderers[len] = r
    end
    return r
end

function captcha:new(config)
    local obj = {
        sessions = {},
        rate_limits = {},
        config = {
            secret = nil,
            token_ttl = 300,
            challenge_ttl = 300,
            max_attempts = 3,
            rate_window = 60,
            rate_limit = 10,
            challenge_rate_limit = 30,
            verify_rate_limit = 10,
            text_length = 6,
            pow_difficulty = 18
        }
    }
    if config then
        for k, v in pairs(config) do
            obj.config[k] = v
        end
    end

    local c = obj.config
    if type(c.pow_difficulty) ~= "number" or c.pow_difficulty < 1 then
        c.pow_difficulty = 18
    end
    if type(c.text_length) ~= "number" or c.text_length < 4 or c.text_length > 10 then
        c.text_length = 6
    end
    c.text_length = floor(c.text_length)

    if type(c.secret) ~= "string" or #c.secret < 16 then
        local sb = random_bytes(48)
        if not sb then error("secure random source unavailable") end
        c.secret = to_hex(sb)
    end

    obj.ipad, obj.opad = hmac_keys(c.secret)
    obj.render = get_renderer(c.text_length)

    setmetatable(obj, captcha)
    return obj
end

function captcha:hmac(message)
    return crypto.sha256(self.opad .. crypto.sha256(self.ipad .. message))
end

function captcha:cleanup()
    local now = os.time()
    local removed_sessions = 0
    local removed_limits = 0
    for token, session in pairs(self.sessions) do
        if session.expires_at < now then
            self.sessions[token] = nil
            removed_sessions = removed_sessions + 1
        end
    end
    for key, data in pairs(self.rate_limits) do
        if data.window_start + (data.expires_in or self.config.rate_window) <= now then
            self.rate_limits[key] = nil
            removed_limits = removed_limits + 1
        end
    end
    return removed_sessions, removed_limits
end

function captcha:check_rate_limit(ip, scope, limit, window)
    local now = os.time()
    scope = scope or "default"
    limit = limit or self.config.rate_limit
    window = window or self.config.rate_window
    local key = ip .. "\0" .. scope
    local limit_data = self.rate_limits[key]

    if not limit_data then
        self.rate_limits[key] = { count = 1, window_start = now, expires_in = window }
        return true, 0
    end

    if limit_data.window_start + window <= now then
        limit_data.count = 1
        limit_data.window_start = now
        return true, 0
    end

    if limit_data.count >= limit then
        return false, (limit_data.window_start + window) - now
    end

    limit_data.count = limit_data.count + 1
    return true, 0
end

function captcha:sign(token, expires_at)
    return self:hmac(token .. ":" .. tostring(expires_at))
end

function captcha:create_challenge()
    local token = generate_token()
    if not token then
        return nil, "failed to generate token"
    end

    local text = generate_text(self.config.text_length)
    if not text then
        return nil, "failed to generate challenge"
    end

    local pow_salt = generate_token()
    if not pow_salt then
        return nil, "failed to generate challenge"
    end

    local now = os.time()
    local expires_at = now + self.config.challenge_ttl

    self.sessions[token] = {
        answer_hash = self:hmac(text:lower()),
        pow_salt = pow_salt,
        pow_difficulty = self.config.pow_difficulty,
        created_at = now,
        expires_at = expires_at,
        attempts = 0,
        verified = false
    }

    local png = self.render(text)

    return token, png, expires_at, self:sign(token, expires_at), pow_salt, self.config.pow_difficulty, "image/png"
end

function captcha:check_pow(session, solution)
    if not session or not session.pow_salt then
        return false, "missing"
    end

    local n = tonumber(solution)
    if not n then
        return false, "missing"
    end
    if n < 0 or n ~= floor(n) or n > 2 ^ 53 then
        return false, "invalid"
    end

    local h = crypto.sha256(session.pow_salt .. sfmt("%.0f", n))
    local bits = 0
    for i = 1, 64 do
        local v = sbyte(h, i)
        local nib = v < 58 and v - 48 or band(v, 0xdf) - 55
        if nib == 0 then
            bits = bits + 4
        else
            bits = bits + (nib >= 8 and 0 or nib >= 4 and 1 or nib >= 2 and 2 or 3)
            break
        end
    end

    if bits >= session.pow_difficulty then
        return true
    end
    return false, "invalid"
end

function captcha:verify_challenge(token, answer, signature, pow_solution)
    if not token or not answer then
        return false, "invalid parameters"
    end

    local session = self.sessions[token]
    if not session then
        return false, "token not found"
    end

    local now = os.time()
    if session.expires_at < now then
        self.sessions[token] = nil
        return false, "token expired"
    end

    if session.verified then
        return false, "already verified"
    end

    if signature and not eq(signature, self:sign(token, session.expires_at)) then
        self.sessions[token] = nil
        return false, "invalid signature"
    end

    local pow_ok, pow_reason = self:check_pow(session, pow_solution)
    if not pow_ok then
        if pow_reason == "missing" then
            return false, "pow_required"
        end
        self.sessions[token] = nil
        return false, "invalid proof of work"
    end

    session.attempts = session.attempts + 1

    if session.attempts > self.config.max_attempts then
        self.sessions[token] = nil
        return false, "too many attempts"
    end

    local ans = tostring(answer)
    if #ans > 64 or not eq(session.answer_hash, self:hmac(ans:lower())) then
        return false, "incorrect answer"
    end

    session.verified = true
    session.verified_at = now
    session.expires_at = now + self.config.token_ttl
    session.access_signature = self:sign(token, session.expires_at)

    return true
end

function captcha:validate_token(token, signature)
    if not token then
        return false, "missing token"
    end

    local session = self.sessions[token]
    if not session then
        return false, "invalid token"
    end

    if not session.verified then
        return false, "token not verified"
    end

    if signature and not eq(signature, session.access_signature) then
        return false, "invalid signature"
    end

    local now = os.time()
    if session.expires_at < now then
        self.sessions[token] = nil
        return false, "token expired"
    end

    return true, session.access_signature
end

function captcha:invalidate_token(token)
    if token and self.sessions[token] then
        self.sessions[token] = nil
        return true
    end
    return false
end

return captcha