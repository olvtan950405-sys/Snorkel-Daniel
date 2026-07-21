-- Signed deps.lock parser.
--
-- Returns a table { repo, ref = {name, commit}, lfs = {{path, oid, size}...},
-- signer, signature, payload } or (nil, "malformed_lockfile").

local M = {}

local function split_lines(text)
  local lines = {}
  for line in (text .. "\n"):gmatch("(.-)\n") do
    lines[#lines + 1] = line
  end
  while #lines > 0 and lines[#lines] == "" do
    lines[#lines] = nil
  end
  return lines
end

function M.parse(text)
  local lines = split_lines(text)
  local last = lines[#lines]
  if not last then return nil, "malformed_lockfile" end
  local signature = last:match("^signature (%S+)$")
  if not signature then return nil, "malformed_lockfile" end

  -- Reconstruct the signed payload from the directive lines.
  local payload_parts = {}
  for i = 1, #lines do
    payload_parts[#payload_parts + 1] = lines[i] .. "\n"
  end
  local payload = table.concat(payload_parts)

  local repo, signer, ref
  local lfs = {}
  for i = 1, #lines - 1 do
    local line = lines[i]
    if line == "" or line:match("^#") then
      -- comment or blank
    else
      local key, rest = line:match("^(%S+)%s+(.*)$")
      if key == "repo" then
        repo = rest
      elseif key == "ref" then
        local name, commit = rest:match("^(%S+)%s+(%x+)$")
        if not name then return nil, "malformed_lockfile" end
        ref = { name = name, commit = commit }
      elseif key == "lfs" then
        local path, oid, size = rest:match("^(%S+)%s+sha256:(%x+)%s+(%d+)$")
        if not path then return nil, "malformed_lockfile" end
        lfs[#lfs + 1] = { path = path, oid = oid, size = tonumber(size) }
      elseif key == "signer" then
        signer = rest
      else
        return nil, "malformed_lockfile"
      end
    end
  end

  if not ref or not signer then return nil, "malformed_lockfile" end
  return {
    repo = repo or "",
    ref = ref,
    lfs = lfs,
    signer = signer,
    signature = signature,
    payload = payload,
  }
end

return M
