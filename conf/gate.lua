-- Anubis gate, rewrite phase (runs BEFORE ssowat's access phase); managed file.
-- cosocket not ngx.location.capture: capture rejects HTTP/2, which YunoHost vhosts speak.

local uri = ngx.var.uri
local host = ngx.var.host

-- Never gate ACME or the YunoHost portal/admin/api.
if uri:find("^/%.well%-known/") or uri:find("^/yunohost/") then
    return
end

-- keep the GUI reachable so admins can toggle protection back off (path=/ hosts can't be protected anyway)
local guard_host = "__GUARD_DOMAIN__"
local guard_prefix = "__GUARD_PREFIX__"
if guard_prefix ~= "" and host == guard_host and
   (uri == guard_prefix or uri:sub(1, #guard_prefix + 1) == guard_prefix .. "/") then
    return
end

-- Header values go verbatim into the check request: strip CR/LF.
local function clean(v)
    if not v then return "" end
    return (tostring(v):gsub("[\r\n]", " "))
end

-- A challenge only works for a page load. Subresources (images, CSS, JS,
-- fonts, feeds, JSON) and non-GET methods come from clients that cannot
-- solve it, and mailing image proxies fetch <img> URLs this way.
local function is_subresource(method, accept, dest, ua)
    if method ~= "GET" and method ~= "HEAD" then return true end
    if dest ~= "" then return dest ~= "document" end
    accept = (accept or ""):lower()
    if accept:find("text/html", 1, true) or accept:find("application/xhtml", 1, true) then
        return false
    end
    for part in accept:gmatch("[^,;]+") do
        local t = part:match("^%s*(.-)%s*$")
        if t ~= "" and t ~= "*/*" then return true end
    end
    -- bare */* from a browser-like agent is a page fetch, not a subresource
    return not (ua or ""):find("Mozilla", 1, true)
end

local mode = "document"
if is_subresource(ngx.req.get_method(), ngx.var.http_accept,
                  (ngx.var.http_sec_fetch_dest or ""):lower(), ngx.var.http_user_agent) then
    mode = "subresource"
end

local sock = ngx.socket.tcp()
sock:settimeouts(300, 500, 1500)

local connected, cerr = sock:connect("127.0.0.1", __PORT__)
if not connected then
    -- Anubis down: fail open rather than blackhole the site.
    ngx.log(ngx.WARN, "anubis gate: connect failed (", cerr, ") - failing open")
    return
end

local sent, serr = sock:send(
    "GET /.within.website/x/cmd/anubis/api/check HTTP/1.1\r\n" ..
    "Host: " .. clean(host) .. "\r\n" ..
    -- subrequest mode: lets policy path_regex rules match the real URL, not the check URL
    "X-Original-URI: " .. clean(uri) .. "\r\n" ..
    -- policy decides: document mode is scored/challenged, subresource skips scoring
    "X-Anubis-Mode: " .. mode .. "\r\n" ..
    "X-Real-IP: " .. clean(ngx.var.anubis_client_ip) .. "\r\n" ..
    "X-Forwarded-Proto: " .. clean(ngx.var.scheme) .. "\r\n" ..
    "User-Agent: " .. clean(ngx.var.http_user_agent) .. "\r\n" ..
    "Accept: " .. clean(ngx.var.http_accept) .. "\r\n" ..
    "Referer: " .. clean(ngx.var.http_referer) .. "\r\n" ..
    "Cookie: " .. clean(ngx.var.http_cookie) .. "\r\n" ..
    "Connection: close\r\n\r\n")
if not sent then
    ngx.log(ngx.WARN, "anubis gate: send failed (", serr, ") - failing open")
    sock:close()
    return
end

local line = sock:receive("*l")
sock:close()

if not line then
    ngx.log(ngx.WARN, "anubis gate: no response from check - failing open")
    return
end

-- status line: "HTTP/1.1 401 Unauthorized"
local status = tonumber((line:match("^HTTP/%d%.%d%s+(%d+)")))

if status == 401 then
    local target = ngx.var.scheme .. "://" .. host .. ngx.var.request_uri
    return ngx.redirect("/.within.website/?redir=" .. ngx.escape_uri(target), 307)
elseif status == 403 then
    -- An explicit DENY rule (e.g. headless browser, AI crawler): block,
    -- do NOT fall through to ssowat (that would expose the login page).
    return ngx.exit(403)
elseif status and status >= 500 then
    ngx.log(ngx.WARN, "anubis gate: check returned ", status, " - failing open")
end
