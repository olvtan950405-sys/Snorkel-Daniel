-- Minimal single-connection HTTP/1.1 server.
--
-- Accepts one request per connection, reads the request line, headers, and a
-- Content-Length body, hands (method, path, body) to the handler, and writes the
-- handler's (status, body) back as a JSON response. This transport layer is not
-- where the verification logic lives.

local socket = require("socket")

local M = {}

local function read_request(client)
  local line = client:receive("*l")
  if not line then return nil end
  local method, path = line:match("^(%S+)%s+(%S+)")
  local headers = {}
  while true do
    local header = client:receive("*l")
    if not header or header == "" then break end
    local key, value = header:match("^(.-):%s*(.*)$")
    if key then headers[key:lower()] = value end
  end
  local length = tonumber(headers["content-length"] or "0") or 0
  local body = ""
  if length > 0 then body = client:receive(length) or "" end
  return method, path, body
end

function M.serve(host, port, handler)
  local server = assert(socket.bind(host, port))
  io.stderr:write(string.format("verifyd listening on %s:%d\n", host, port))
  io.stderr:flush()
  while true do
    local client = server:accept()
    if client then
      client:settimeout(10)
      local method, path, body = read_request(client)
      if method then
        local status, resp = handler(method, path, body)
        local message = string.format(
          "HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
          status, #resp, resp)
        client:send(message)
      end
      client:close()
    end
  end
end

return M
