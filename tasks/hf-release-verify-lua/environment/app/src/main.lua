-- Entry point: wire the HTTP transport to the verification handler.

package.path = "/app/src/?.lua;" .. package.path

local server = require("server")
local service = require("verify_service")

local host = os.getenv("VERIFYD_HOST") or "127.0.0.1"
local port = tonumber(os.getenv("VERIFYD_PORT") or "8770")

server.serve(host, port, function(method, path, body)
  return service.handle(method, path, body)
end)
