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

local function scan_conflicts(bundle)
  local conflicts = {}
  for _, rel in ipairs(list_files(bundle)) do
    local data = read_file(bundle .. "/" .. rel)
    if data and has_conflict(data) then conflicts[#conflicts + 1] = rel end
  end
  table.sort(conflicts)
  return conflicts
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

<<<<<<< HEAD
  local conflicts = scan_conflicts(bundle)
  if #conflicts > 0 then
    return response({ ok = false, reason = "conflict_markers", conflicts = conflicts })
  end

  local pub = cfg.maintainers .. "/" .. lock.signer .. ".pub"
  if not file_exists(pub) or not signature.verify(pub, lock.payload, lock.signature) then
    return response({ ok = false, reason = "signature_invalid", repo = lock.repo, signer = lock.signer })
  end
=======
  local pub = cfg.maintainers .. "/" .. lock.signer .. ".pub"
  if not file_exists(pub) or not signature.verify(pub, lock.payload, lock.signature) then
    return response({ ok = false, reason = "signature_invalid", repo = lock.repo, signer = lock.signer })
  end

  local conflicts = scan_conflicts(bundle)
  if #conflicts > 0 then
    return response({ ok = false, reason = "conflict_markers", repo = lock.repo, signer = lock.signer, conflicts = conflicts })
  end
>>>>>>> parent of 9f3c1e2 (split lockfile verification into stages)

  local actual = gitmodel.resolve_ref(cfg.remote, lock.ref.name)
  local ref_status = "ok"
  if actual == nil then
    ref_status = "missing"
  elseif actual ~= lock.ref.commit then
    ref_status = "mismatch"
  end
  if ref_status ~= "ok" then
    return response({ ok = false, reason = "ref_mismatch", repo = lock.repo, signer = lock.signer, ref = ref_status })
  end

  return response({ ok = true, reason = "verified", repo = lock.repo, signer = lock.signer, ref = ref_status })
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
