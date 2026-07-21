-- Resolves pinned refs and LFS artifacts against the upstream model remote.

local shellsafe = require("shellsafe")

local M = {}

-- Resolve <ref-name> on the remote to its commit sha, or nil when absent.
function M.resolve_ref(remote, refname)
  local out = shellsafe.capture({ "git", "ls-remote", remote, refname })
  for line in out:gmatch("[^\n]+") do
    local sha, name = line:match("^(%x+)%s+(%S+)")
    if name == refname then return sha end
  end
  return nil
end

-- The LFS pointer blob stored at <commit>:<path> in the remote, or nil.
local function pointer_blob(remote, commit, path)
  local spec = commit .. ":" .. path
  local out, code = shellsafe.capture({ "git", "--git-dir=" .. remote, "cat-file", "-p", spec })
  if code ~= 0 then return nil end
  return out
end

local function parse_pointer(text)
  if not text then return nil end
  local oid = text:match("oid sha256:(%x+)")
  local size = text:match("size (%d+)")
  if not oid or not size then return nil end
  return oid, tonumber(size)
end

-- Status for one pinned LFS entry: "ok", "pointer_mismatch", "object_mismatch"
-- or "object_missing".
function M.check_lfs(remote, store, commit, path, want_oid, want_size)
  local ptr_oid, ptr_size = parse_pointer(pointer_blob(remote, commit, path))
  if ptr_oid ~= want_oid or ptr_size ~= want_size then
    return "pointer_mismatch"
  end
  return "ok"
end

return M
