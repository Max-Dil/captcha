local constants = {}

constants.METHODS = {
    GET = "GET",
    POST = "POST",
    PUT = "PUT",
    DELETE = "DELETE",
    PATCH = "PATCH",
    HEAD = "HEAD",
    OPTIONS = "OPTIONS"
}

constants.STATUS_CODES = {
    [100] = "Continue",
    [101] = "Switching Protocols",
    [200] = "OK",
    [201] = "Created",
    [204] = "No Content",
    [301] = "Moved Permanently",
    [302] = "Found",
    [304] = "Not Modified",
    [400] = "Bad Request",
    [401] = "Unauthorized",
    [403] = "Forbidden",
    [404] = "Not Found",
    [405] = "Method Not Allowed",
    [500] = "Internal Server Error",
    [502] = "Bad Gateway",
    [503] = "Service Unavailable",
    [202] = "Accepted",
    [206] = "Partial Content",
    [307] = "Temporary Redirect",
    [429] = "Too Many Requests",
    [504] = "Gateway Timeout",
}

constants.MIME_TYPES = {
    -- Text
    ["html"] = "text/html",
    ["htm"] = "text/html",
    ["css"] = "text/css",
    ["js"] = "application/javascript",
    ["json"] = "application/json",
    ["txt"] = "text/plain",
    ["md"] = "text/markdown",
    ["xml"] = "application/xml",

    -- Images
    ["png"] = "image/png",
    ["jpg"] = "image/jpeg",
    ["jpeg"] = "image/jpeg",
    ["gif"] = "image/gif",
    ["svg"] = "image/svg+xml",
    ["ico"] = "image/x-icon",
    ["bmp"] = "image/bmp",
    ["webp"] = "image/webp",

    -- Sounds
    ["mp3"] = "audio/mpeg",
    ["mp4"] = "video/mp4",
    ["csv"] = "text/csv",
    ["bin"] = "application/octet-stream",

    -- Fonts
    ["woff"] = "font/woff",
    ["woff2"] = "font/woff2",
    ["ttf"] = "font/ttf",
    ["eot"] = "application/vnd.ms-fontobject",

    -- Application
    ["pdf"] = "application/pdf",
    ["zip"] = "application/zip",
    ["tar"] = "application/x-tar",
    ["gz"] = "application/gzip"
}

return constants