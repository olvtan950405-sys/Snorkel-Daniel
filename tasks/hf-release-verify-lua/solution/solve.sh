#!/usr/bin/env bash
set -euo pipefail

# Repairs the four modules the conflicted rebase left broken:
#   - shellsafe.lua   : quote every argument so lockfile-supplied paths and refs
#                       can never be interpreted by the shell (injection-safe).
#   - lockfile.lua    : sign/verify over the correct payload (every line before
#                       the signature line), not the whole file.
#   - gitmodel.lua    : verify the LFS object bytes against the pinned oid/size,
#                       not just the pointer blob.
#   - verify_service.lua : resolve the merge conflict into the contract's gate
#                       order and field population, including the artifact stage.
# The remaining modules (server, main, signature, canonical) are already correct.

cd "${APP_DIR:-/app}"

cat > src/shellsafe.lua <<'EOF_shellsafe'
-- Helper for driving external tools (git, openssl, sha256sum) and capturing
-- their stdout without letting any argument reach a shell unquoted.

local M = {}

local function shquote(s)
  return "'" .. tostring(s):gsub("'", "'\\''") .. "'"
end

-- Run argv and return (stdout, exit_code). Each argument is individually
-- single-quoted, so a path or ref carrying shell metacharacters is passed
-- through literally and cannot inject commands.
function M.capture(argv)
  local parts = {}
  for i = 1, #argv do parts[i] = shquote(argv[i]) end
  local command = table.concat(parts, " ") .. " 2>/dev/null"
  local pipe = io.popen(command, "r")
  if not pipe then return "", 127 end
  local out = pipe:read("*a") or ""
  local ok, _, code = pipe:close()
  if code == nil then code = ok and 0 or 1 end
  return out, code
end

return M
EOF_shellsafe

cat > src/lockfile.lua <<'EOF_lockfile'
-- Signed deps.lock parser.
--
-- Returns a table { repo, ref = {name, commit}, lfs = {{path, oid, size}...},
-- signer, signature, payload } or (nil, "malformed_lockfile"). The signed
-- payload is every line preceding the final signature line, each terminated by a
-- single newline.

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

  -- The payload is every directive line before the signature line.
  local payload_parts = {}
  for i = 1, #lines - 1 do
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
EOF_lockfile

cat > src/gitmodel.lua <<'EOF_gitmodel'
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

-- SHA-256 and byte size of the stored object for `oid`, or nil when absent.
local function object_sha(store, oid)
  local path = store .. "/" .. oid
  local f = io.open(path, "rb")
  if not f then return nil end
  local data = f:read("*a") or ""
  f:close()
  local out, code = shellsafe.capture({ "sha256sum", path })
  if code ~= 0 then return nil end
  local sum = out:match("(%x+)")
  return sum, #data
end

-- Status for one pinned LFS entry: "ok", "pointer_mismatch", "object_mismatch"
-- or "object_missing". The pointer blob must carry the pinned oid and size, and
-- the stored object bytes must hash to that oid with that size.
function M.check_lfs(remote, store, commit, path, want_oid, want_size)
  local ptr_oid, ptr_size = parse_pointer(pointer_blob(remote, commit, path))
  if ptr_oid ~= want_oid or ptr_size ~= want_size then
    return "pointer_mismatch"
  end
  local sum, size = object_sha(store, want_oid)
  if sum == nil then return "object_missing" end
  if sum ~= want_oid or size ~= want_size then return "object_mismatch" end
  return "ok"
end

return M
EOF_gitmodel

cat > src/verify_service.lua <<'EOF_service'
-- Release verification endpoint.
--
-- handle() dispatches POST /verify-lock to verify(), which walks the gates in
-- the order the contract defines and renders the canonical response. See
-- /app/docs/verify-contract.md for the input formats, the gate precedence, and
-- the exact response schema.

package.path = "/app/src/?.lua;" .. package.path

local canonical = require("canonical")
local lockfile = require("lockfile")
local signature = require("signature")
local gitmodel = require("gitmodel")
local shellsafe = require("shellsafe")

local M = {}

local function config()
  return {
    maintainers = os.getenv("MAINTAINERS_DIR") or "/app/data/maintainers",
    remote = os.getenv("MODEL_REMOTE") or "/app/data/model-remote.git",
    store = os.getenv("LFS_STORE") or "/app/data/lfs-store",
  }
end

local function file_exists(path)
  local f = io.open(path, "rb")
  if f then f:close(); return true end
  return false
end

local function read_file(path)
  local f = io.open(path, "rb")
  if not f then return nil end
  local data = f:read("*a")
  f:close()
  return data
end

local function list_files(dir)
  local out = shellsafe.capture({ "find", dir, "-type", "f" })
  local files = {}
  for line in out:gmatch("[^\n]+") do
    local rel = line
    if line:sub(1, #dir + 1) == dir .. "/" then rel = line:sub(#dir + 2) end
    files[#files + 1] = rel
  end
  table.sort(files)
  return files
end

local function has_conflict(text)
  for line in (text .. "\n"):gmatch("(.-)\n") do
    if line:match("^<<<<<<<") or line:match("^>>>>>>>") or line:match("^|||||||") or line == "=======" then
      return true
    end
  end
  return false
end

local function scan_conflicts(bundle)
  local conflicts = {}
  for _, rel in ipairs(list_files(bundle)) do
    local data = read_file(bundle .. "/" .. rel)
    if data and has_conflict(data) then conflicts[#conflicts + 1] = rel end
  end
  table.sort(conflicts)
  return conflicts
end

local function response(fields)
  return canonical.encode({
    ok = fields.ok,
    reason = fields.reason,
    repo = fields.repo or "",
    signer = fields.signer or "",
    ref = fields.ref or "",
    conflicts = canonical.array(fields.conflicts or {}),
    artifacts = canonical.array(fields.artifacts or {}),
  })
end

local function verify(bundle)
  local cfg = config()
  local lockpath = bundle .. "/deps.lock"
  if not file_exists(lockpath) then
    return response({ ok = false, reason = "lockfile_missing" })
  end
  local lock, err = lockfile.parse(read_file(lockpath))
  if not lock then
    return response({ ok = false, reason = err or "malformed_lockfile" })
  end

  -- gate 3: the lockfile must be signed by a trusted maintainer.
  local pub = cfg.maintainers .. "/" .. lock.signer .. ".pub"
  if not file_exists(pub) or not signature.verify(pub, lock.payload, lock.signature) then
    return response({ ok = false, reason = "signature_invalid", repo = lock.repo, signer = lock.signer })
  end

  -- gate 4: the bundle must carry no unresolved merge conflict.
  local conflicts = scan_conflicts(bundle)
  if #conflicts > 0 then
    return response({ ok = false, reason = "conflict_markers", repo = lock.repo, signer = lock.signer, conflicts = conflicts })
  end

  -- gate 5/6: the pinned ref and every pinned artifact must match the remote.
  local actual = gitmodel.resolve_ref(cfg.remote, lock.ref.name)
  local ref_status = "ok"
  if actual == nil then
    ref_status = "missing"
  elseif actual ~= lock.ref.commit then
    ref_status = "mismatch"
  end

  local artifacts = {}
  local artifact_bad = false
  for _, entry in ipairs(lock.lfs) do
    local status = gitmodel.check_lfs(cfg.remote, cfg.store, lock.ref.commit, entry.path, entry.oid, entry.size)
    if status ~= "ok" then artifact_bad = true end
    artifacts[#artifacts + 1] = { name = entry.path, status = status }
  end
  table.sort(artifacts, function(a, b) return a.name < b.name end)

  if ref_status ~= "ok" then
    return response({ ok = false, reason = "ref_mismatch", repo = lock.repo, signer = lock.signer, ref = ref_status, artifacts = artifacts })
  end
  if artifact_bad then
    return response({ ok = false, reason = "artifact_mismatch", repo = lock.repo, signer = lock.signer, ref = ref_status, artifacts = artifacts })
  end
  return response({ ok = true, reason = "verified", repo = lock.repo, signer = lock.signer, ref = ref_status, artifacts = artifacts })
end

function M.handle(method, path, body)
  if method ~= "POST" or path ~= "/verify-lock" then
    return "404 Not Found", "{}\n"
  end
  local bundle = body and body:match('"bundle"%s*:%s*"(.-)"')
  if not bundle then
    return "400 Bad Request", '{"error":"missing bundle"}\n'
  end
  return "200 OK", verify(bundle)
end

return M
EOF_service

echo "verifyd repaired."
