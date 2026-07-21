-- Helper for driving external tools (git, openssl, sha256sum) and capturing
-- their stdout.

local M = {}

-- Run argv and return (stdout, exit_code).
function M.capture(argv)
  local command = table.concat(argv, " ") .. " 2>/dev/null"
  local pipe = io.popen(command, "r")
  if not pipe then return "", 127 end
  local out = pipe:read("*a") or ""
  local ok, _, code = pipe:close()
  if code == nil then code = ok and 0 or 1 end
  return out, code
end

return M
