local captcha_lib = require("lib.captcha")

local behavior = {}
behavior.__index = behavior

local DEFAULTS = {
    pass_score = 60,
    min_solve_time = 1.2,
    max_score_decay = 0.5,
    base_score = 75
}

function behavior:new(config)
    local obj = {
        config = {},
        ip_history = {}
    }
    if config then
        for k, v in pairs(config) do
            obj.config[k] = v
        end
    end
    for k, v in pairs(DEFAULTS) do
        if obj.config[k] == nil then
            obj.config[k] = v
        end
    end
    setmetatable(obj, behavior)
    return obj
end

local function clamp(v, min, max)
    if v < min then return min end
    if v > max then return max end
    return v
end

local function mean(t, n)
    local s = 0
    for i = 1, n do s = s + t[i] end
    return s / n
end

local function variance(t, n)
    if n < 2 then return 0 end
    local m = mean(t, n)
    local s = 0
    for i = 1, n do
        local d = t[i] - m
        s = s + d * d
    end
    return s / (n - 1)
end

function behavior:cleanup()
    local now = os.time()
    local removed = 0
    for ip, data in pairs(self.ip_history) do
        if data.updated_at + 300 < now then
            self.ip_history[ip] = nil
            removed = removed + 1
        end
    end
    return removed
end

local function finite(v)
    if v ~= v or v == math.huge or v == -math.huge then
        return 0
    end
    return v
end

function behavior:analyze_events(events)
    local score = self.config.base_score

    if type(events) ~= "table" then
        return 0, { reason = "no events" }
    end

    local mouse = events.mouse
    local keys = events.keys
    local meta = events.meta or {}

    local details = {}
    local n_mouse = (type(mouse) == "table" and #mouse) or 0
    local n_keys = (type(keys) == "table" and #keys) or 0

    if n_mouse >= 10 then
        local points = mouse
        local n = n_mouse

        local distances = {}
        local angles = {}
        local velocities = {}

        local prev = nil
        for i = 1, n do
            local p = points[i]
            if type(p) ~= "table" or type(p.x) ~= "number" or type(p.y) ~= "number" or type(p.t) ~= "number" then
                score = score - 30
                details.bad_events = true
                break
            end

            if prev then
                local dx = p.x - prev.x
                local dy = p.y - prev.y
                local dt = p.t - prev.t
                local dist = math.sqrt(dx * dx + dy * dy)

                if dist > 0.01 then
                    distances[#distances + 1] = dist
                    angles[#angles + 1] = math.atan2(dy, dx)
                    if dt > 0 and dt < 2000 then
                        velocities[#velocities + 1] = dist / dt
                    end

                    if dist > 400 and not details.teleport then
                        score = score - 10
                        details.teleport = true
                    end
                end
            end
            prev = p
        end

        local nd = #distances
        local nv = #velocities
        if nd >= 8 and nv >= 2 then
            local avg_v = finite(mean(velocities, nv))
            local v_var = finite(variance(velocities, nv))

            if avg_v > 4 then
                score = score - 20
                details.too_fast = true
            elseif avg_v > 0 and avg_v < 0.02 then
                score = score - 5
                details.too_slow = true
            end

            local v_cv = avg_v > 0 and math.sqrt(v_var) / avg_v or 0
            v_cv = finite(v_cv)

            local angle_changes = 0
            for i = 2, #angles do
                local da = math.abs(angles[i] - angles[i - 1])
                if da > math.pi then da = math.pi * 2 - da end
                if da > 0.15 then
                    angle_changes = angle_changes + 1
                end
            end

            local turn_ratio = angle_changes / nd

            -- steady velocity and a straight path are the same signal: a straight,
            -- evenly paced move is what a hand does too, so penalise the pair once
            local synthetic = 0
            if v_cv < 0.25 then synthetic = synthetic + 1 end
            if turn_ratio < 0.05 then synthetic = synthetic + 1 end

            if synthetic >= 2 then
                score = score - 14
                details.synthetic_path = true
            elseif synthetic == 1 then
                score = score - 8
                if v_cv < 0.25 then details.robotic_velocity = true else details.straight_line = true end
            end

            if v_cv > 0.4 then score = score + 8 end
            if turn_ratio > 0.15 then score = score + 8 end

            details.turn_ratio = string.format("%.2f", turn_ratio)
            details.v_cv = string.format("%.2f", v_cv)
        end

        if n_mouse > 800 then
            score = score - 5
            details.event_flood = true
        end
    else
        -- touch devices, keyboard/accessibility users and short visits have no mousemove
        score = score - 5
        details.no_mouse = true
    end

    if n_keys >= 2 then
        local intervals = {}
        local prev = nil
        for i = 1, n_keys do
            local k = keys[i]
            if type(k) ~= "table" or type(k.t) ~= "number" then
                score = score - 30
                details.bad_keys = true
                break
            end
            if prev then
                local dt = k.t - prev
                if dt >= 0 and dt < 10000 then
                    intervals[#intervals + 1] = dt
                end
                if dt > 0 and dt < 15 and not details.machine_typing then
                    score = score - 25
                    details.machine_typing = true
                end
            end
            prev = k.t
        end

        local ni = #intervals
        if ni >= 2 then
            local m = finite(mean(intervals, ni))
            local v = finite(variance(intervals, ni))
            local cv = m > 0 and math.sqrt(v) / m or 0
            cv = finite(cv)

            if cv < 0.1 then
                score = score - 15
                details.mechanical_typing = true
            elseif cv > 0.3 then
                score = score + 5
            end
            details.key_cv = string.format("%.2f", cv)
        end
    else
        score = score - 15
        details.no_keys = true
    end

    -- solved captcha without any human interaction at all
    if n_mouse == 0 and n_keys == 0 then
        score = score - 40
        details.no_interaction = true
    end

    if type(meta.solve_time) == "number" then
        local st = meta.solve_time
        if st < self.config.min_solve_time * 1000 then
            score = score - 25
            details.solved_too_fast = true
        elseif st > 60000 then
            score = score - 5
        else
            score = score + 5
        end
        details.solve_time = string.format("%.0f", st)
    else
        score = score - 15
        details.no_solve_time = true
    end

    if meta.screen and type(meta.screen.w) == "number" and meta.screen.w < 100 then
        score = score - 10
        details.tiny_screen = true
    end

    score = math.floor(finite(score))
    score = clamp(score, 0, 100)
    return score, details
end

function behavior:check_ip_pattern(ip, now)
    now = now or os.time()
    local hist = self.ip_history[ip]

    if not hist then
        self.ip_history[ip] = {
            requests = { now },
            updated_at = now
        }
        return true, {}
    end

    local reqs = hist.requests
    reqs[#reqs + 1] = now
    if #reqs > 20 then
        table.remove(reqs, 1)
    end
    hist.updated_at = now

    local flags = {}

    if #reqs >= 5 then
        local intervals = {}
        for i = 2, #reqs do
            intervals[#intervals + 1] = reqs[i] - reqs[i - 1]
        end

        local m = mean(intervals, #intervals)
        local v = variance(intervals, #intervals)
        local cv = m > 0 and math.sqrt(v) / m or 0

        if cv < 0.05 and m < 10 then
            flags.precise_interval = true
        end
    end

    local solves_last_minute = 0
    for i = #reqs, 1, -1 do
        if now - reqs[i] <= 60 then
            solves_last_minute = solves_last_minute + 1
        else
            break
        end
    end
    if solves_last_minute > 15 then
        flags.high_frequency = true
    end

    local trusted = not flags.precise_interval and not flags.high_frequency
    return trusted, flags
end

function behavior:evaluate(ip, events)
    local trusted, flags = self:check_ip_pattern(ip)
    local score, details = self:analyze_events(events)

    for flag in pairs(flags) do
        details["ip_" .. flag] = true
    end

    if flags.precise_interval then
        score = score - 25
    end
    if flags.high_frequency then
        score = score - 15
    end

    score = clamp(math.floor(finite(score)), 0, 100)

    return {
        score = score,
        trusted = score >= self.config.pass_score,
        ip_trusted = trusted,
        details = details
    }
end

return behavior
