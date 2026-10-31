local cjson = require("cjson")

local metrics = {}
metrics.__index = metrics

local MAX_RANGE_DAYS = 30
local MAX_STORED_DAYS = 62
local MINUTE_RETENTION = 180
local SECOND_RETENTION = 300
local RECENT_LIMIT = 200
local DAY_IP_LIMIT = 500
local MINUTE_IP_LIMIT = 200
local SECOND_IP_LIMIT = 100
local SCORE_LABELS = { "0-20", "20-40", "40-60", "60-80", "80-100" }

local COUNT_FIELDS = {
    "requests", "challenges", "verified", "failed", "suspicious",
    "rate_limited", "bad_requests", "validated", "validation_failed",
    "admin_logins", "admin_login_failed", "score_sum", "score_count"
}

local function new_bucket()
    local bucket = {}
    for i = 1, #COUNT_FIELDS do
        bucket[COUNT_FIELDS[i]] = 0
    end
    bucket.scores = { 0, 0, 0, 0, 0 }
    bucket.codes = {}
    bucket.ips = {}
    bucket.ip_count = 0
    return bucket
end

local function ensure_bucket(src)
    local bucket = new_bucket()
    if type(src) == "table" then
        for i = 1, #COUNT_FIELDS do
            local key = COUNT_FIELDS[i]
            if type(src[key]) == "number" then
                bucket[key] = src[key]
            end
        end
        if type(src.scores) == "table" then
            for i = 1, 5 do
                if type(src.scores[i]) == "number" then
                    bucket.scores[i] = src.scores[i]
                end
            end
        end
        if type(src.codes) == "table" then
            for key, value in pairs(src.codes) do
                if type(key) == "string" and type(value) == "number" then
                    bucket.codes[key] = value
                end
            end
        end
        if type(src.ips) == "table" then
            for key, value in pairs(src.ips) do
                if type(key) == "string" and type(value) == "number" then
                    bucket.ips[key] = value
                    bucket.ip_count = bucket.ip_count + 1
                end
            end
        end
    end
    return bucket
end

local function score_bucket(score)
    local index = math.floor(score / 20) + 1
    if index < 1 then index = 1 end
    if index > 5 then index = 5 end
    return index
end

local function add_ip(bucket, ip, limit)
    if type(ip) ~= "string" or ip == "" then
        return
    end
    local current = bucket.ips[ip]
    if current then
        bucket.ips[ip] = current + 1
        return
    end
    if bucket.ip_count >= limit then
        return
    end
    bucket.ips[ip] = 1
    bucket.ip_count = bucket.ip_count + 1
end

local function apply_event(bucket, name, fields, ip_limit)
    if name == "request" then
        bucket.requests = bucket.requests + 1
    elseif name == "challenge" then
        bucket.challenges = bucket.challenges + 1
    elseif name == "challenge_rate_limited" or name == "verify_rate_limited" then
        bucket.rate_limited = bucket.rate_limited + 1
    elseif name == "verify_success" then
        bucket.verified = bucket.verified + 1
        local score = tonumber(fields.score) or 0
        bucket.score_sum = bucket.score_sum + score
        bucket.score_count = bucket.score_count + 1
        bucket.scores[score_bucket(score)] = bucket.scores[score_bucket(score)] + 1
    elseif name == "verify_failed" then
        bucket.failed = bucket.failed + 1
        local code = fields.code or "unknown"
        bucket.codes[code] = (bucket.codes[code] or 0) + 1
    elseif name == "suspicious" then
        bucket.suspicious = bucket.suspicious + 1
        bucket.failed = bucket.failed + 1
        local code = fields.code or "suspicious_behavior"
        bucket.codes[code] = (bucket.codes[code] or 0) + 1
    elseif name == "bad_request" then
        bucket.bad_requests = bucket.bad_requests + 1
    elseif name == "validate" then
        bucket.validated = bucket.validated + 1
    elseif name == "validate_failed" then
        bucket.validation_failed = bucket.validation_failed + 1
    elseif name == "admin_login_success" then
        bucket.admin_logins = bucket.admin_logins + 1
    elseif name == "admin_login_failed" then
        bucket.admin_login_failed = bucket.admin_login_failed + 1
    end

    add_ip(bucket, fields.ip, ip_limit or DAY_IP_LIMIT)
end

local function accumulate(dst, src)
    for i = 1, #COUNT_FIELDS do
        local key = COUNT_FIELDS[i]
        dst[key] = dst[key] + (src[key] or 0)
    end
    for i = 1, 5 do
        dst.scores[i] = dst.scores[i] + (src.scores[i] or 0)
    end
    for key, value in pairs(src.codes or {}) do
        dst.codes[key] = (dst.codes[key] or 0) + value
    end
    for key, value in pairs(src.ips or {}) do
        if dst.ips[key] == nil then
            dst.ip_count = dst.ip_count + 1
        end
        dst.ips[key] = (dst.ips[key] or 0) + value
    end
end

local function ratio(part, total)
    if total <= 0 then
        return 0
    end
    return part / total
end

local function avg_score(bucket)
    if bucket.score_count <= 0 then
        return 0
    end
    return bucket.score_sum / bucket.score_count
end

local function success_rate(bucket)
    return ratio(bucket.verified, bucket.verified + bucket.failed) * 100
end

local function unique_ips(bucket)
    local count = 0
    for _ in pairs(bucket.ips) do
        count = count + 1
    end
    return count
end

local function sorted_codes(codes)
    local list = {}
    for code, count in pairs(codes) do
        list[#list + 1] = { code = code, count = count }
    end
    table.sort(list, function(a, b)
        if a.count == b.count then
            return a.code < b.code
        end
        return a.count > b.count
    end)
    return list
end

local function sorted_ips(ips, limit)
    local list = {}
    for ip, count in pairs(ips) do
        list[#list + 1] = { ip = ip, count = count }
    end
    table.sort(list, function(a, b)
        if a.count == b.count then
            return a.ip < b.ip
        end
        return a.count > b.count
    end)
    while #list > limit do
        list[#list] = nil
    end
    return list
end

local function date_key(timestamp)
    return os.date("%Y-%m-%d", timestamp)
end

local function summary_fields(bucket)
    return {
        requests = bucket.requests,
        challenges = bucket.challenges,
        verified = bucket.verified,
        failed = bucket.failed,
        suspicious = bucket.suspicious,
        rate_limited = bucket.rate_limited,
        bad_requests = bucket.bad_requests,
        validated = bucket.validated,
        validation_failed = bucket.validation_failed,
        admin_logins = bucket.admin_logins,
        admin_login_failed = bucket.admin_login_failed,
        avg_score = avg_score(bucket),
        success_rate = success_rate(bucket)
    }
end

function metrics:new(options)
    options = options or {}
    local obj = {
        path = options.path or "data/metrics.json",
        save_interval = options.save_interval or 10,
        started_at = os.time(),
        days = {},
        minutes = {},
        seconds = {},
        recent = {},
        dirty = false,
        last_save = 0
    }
    setmetatable(obj, metrics)

    local dir = obj.path:match("^(.*)/[^/]+$")
    if dir and dir ~= "" then
        pcall(os.execute, "mkdir -p " .. dir)
    end

    obj:load()
    return obj
end

function metrics:load()
    local file = io.open(self.path, "r")
    if not file then
        return false
    end
    local content = file:read("*a")
    file:close()

    local ok, data = pcall(cjson.decode, content)
    if not ok or type(data) ~= "table" or type(data.days) ~= "table" then
        return false
    end

    for key, value in pairs(data.days) do
        if type(key) == "string" and key:match("^%d%d%d%d%-%d%d%-%d%d$") then
            self.days[key] = ensure_bucket(value)
        end
    end

    self:prune_days()
    return true
end

function metrics:save()
    if not self.dirty then
        return true
    end

    self:prune_days()

    local payload = {
        version = 1,
        saved_at = os.time(),
        days = self.days
    }

    local ok, encoded = pcall(cjson.encode, payload)
    if not ok then
        return false
    end

    local tmp = self.path .. ".tmp"
    local file = io.open(tmp, "w")
    if not file then
        return false
    end
    file:write(encoded)
    file:close()

    local renamed = os.rename(tmp, self.path)
    if not renamed then
        return false
    end

    self.dirty = false
    self.last_save = os.time()
    return true
end

function metrics:maybe_save()
    if not self.dirty then
        return
    end
    local now = os.time()
    if now - self.last_save >= self.save_interval then
        self:save()
    end
end

function metrics:day_bucket(timestamp)
    local key = date_key(timestamp)
    local bucket = self.days[key]
    if not bucket then
        bucket = new_bucket()
        self.days[key] = bucket
    end
    return bucket
end

function metrics:minute_bucket(timestamp)
    local key = math.floor(timestamp / 60)
    local bucket = self.minutes[key]
    if not bucket then
        bucket = new_bucket()
        self.minutes[key] = bucket
    end
    return bucket
end

function metrics:second_bucket(timestamp)
    local bucket = self.seconds[timestamp]
    if not bucket then
        bucket = new_bucket()
        self.seconds[timestamp] = bucket
    end
    return bucket
end

function metrics:push_recent(name, fields, timestamp)
    self.recent[#self.recent + 1] = {
        ts = timestamp,
        event = name,
        ip = fields.ip,
        score = fields.score,
        code = fields.code,
        reason = fields.reason
    }
    while #self.recent > RECENT_LIMIT do
        table.remove(self.recent, 1)
    end
end

function metrics:prune_days()
    local cutoff = os.time() - MAX_STORED_DAYS * 86400
    local cutoff_key = date_key(cutoff)
    for key in pairs(self.days) do
        if key < cutoff_key then
            self.days[key] = nil
        end
    end
end

function metrics:cleanup(timestamp)
    local current_minute = math.floor(timestamp / 60)
    local old_minute = current_minute - MINUTE_RETENTION
    for key in pairs(self.minutes) do
        if key < old_minute then
            self.minutes[key] = nil
        end
    end

    local old_second = timestamp - SECOND_RETENTION
    for key in pairs(self.seconds) do
        if key < old_second then
            self.seconds[key] = nil
        end
    end
end

function metrics:record(name, fields)
    fields = fields or {}
    local timestamp = fields.ts or os.time()

    apply_event(self:day_bucket(timestamp), name, fields, DAY_IP_LIMIT)
    apply_event(self:minute_bucket(timestamp), name, fields, MINUTE_IP_LIMIT)
    apply_event(self:second_bucket(timestamp), name, fields, SECOND_IP_LIMIT)

    if name ~= "request" then
        self:push_recent(name, fields, timestamp)
    end

    self.dirty = true
    self:cleanup(timestamp)
    self:maybe_save()
end

function metrics:window_bucket(window)
    local timestamp = os.time()
    local cutoff = timestamp - window
    local total = new_bucket()
    for key, bucket in pairs(self.seconds) do
        if key >= cutoff and key <= timestamp then
            accumulate(total, bucket)
        end
    end
    return total
end

function metrics:minute_series(count)
    local timestamp = os.time()
    local current = math.floor(timestamp / 60)
    local series = {}
    for offset = count - 1, 0, -1 do
        local key = current - offset
        local bucket = self.minutes[key] or new_bucket()
        local entry = summary_fields(bucket)
        entry.ts = key * 60
        series[#series + 1] = entry
    end
    return series
end

function metrics:stats(range_days, extras)
    range_days = math.floor(tonumber(range_days) or 7)
    if range_days < 1 then range_days = 1 end
    if range_days > MAX_RANGE_DAYS then range_days = MAX_RANGE_DAYS end

    local now = os.time()
    local history = {}
    local totals = new_bucket()

    for offset = range_days - 1, 0, -1 do
        local timestamp = now - offset * 86400
        local key = date_key(timestamp)
        local bucket = self.days[key] or new_bucket()
        local entry = summary_fields(bucket)
        entry.date = key
        history[#history + 1] = entry
        accumulate(totals, bucket)
    end

    local summary = summary_fields(totals)
    summary.unique_ips = unique_ips(totals)
    summary.verify_attempts = totals.verified + totals.failed

    local scores = {}
    for i = 1, 5 do
        scores[i] = { label = SCORE_LABELS[i], count = totals.scores[i] }
    end

    local realtime_bucket = self:window_bucket(60)
    local realtime = summary_fields(realtime_bucket)
    realtime.window_seconds = 60

    local active = (type(extras) == "table" and extras.active) or {}

    return {
        generated_at = now,
        started_at = self.started_at,
        uptime_seconds = now - self.started_at,
        range_days = range_days,
        summary = summary,
        realtime = realtime,
        history = history,
        scores = scores,
        codes = sorted_codes(totals.codes),
        top_ips = sorted_ips(totals.ips, 10),
        minutes = self:minute_series(60),
        recent = self.recent,
        active = active
    }
end

return metrics