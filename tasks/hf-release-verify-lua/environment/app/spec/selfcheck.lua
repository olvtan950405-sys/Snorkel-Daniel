-- Lightweight self-check for the pure modules. Run with:
--   lua5.4 /app/spec/selfcheck.lua
-- It does not need the network, git, or openssl; it only exercises the JSON
-- encoder and the lockfile parser so a developer can sanity-check a change fast.

package.path = "/app/src/?.lua;" .. package.path

local canonical = require("canonical")
local lockfile = require("lockfile")

local failures = 0
local function check(name, cond)
  if cond then
    print("ok   - " .. name)
  else
    print("FAIL - " .. name)
    failures = failures + 1
  end
end

-- Canonical JSON: keys sorted, compact separators, one trailing newline.
local encoded = canonical.encode({
  ok = true,
  reason = "verified",
  artifacts = canonical.array({ { name = "b.bin", status = "ok" }, { name = "a.bin", status = "ok" } }),
})
check("canonical sorts object keys", encoded ==
  '{"artifacts":[{"name":"b.bin","status":"ok"},{"name":"a.bin","status":"ok"}],"ok":true,"reason":"verified"}\n')
check("empty array encodes as []", canonical.encode(canonical.array({})) == "[]\n")

-- Lockfile parsing of a well-formed sample.
local sample = table.concat({
  "# verifyd lockfile v1",
  "repo demo/model",
  "ref refs/heads/main 0123456789abcdef0123456789abcdef01234567",
  "lfs weights.bin sha256:" .. string.rep("a", 64) .. " 128",
  "signer alice",
  "signature QUJD",
}, "\n") .. "\n"
local lock, err = lockfile.parse(sample)
check("lockfile parses", lock ~= nil)
if lock then
  check("lockfile repo", lock.repo == "demo/model")
  check("lockfile ref name", lock.ref.name == "refs/heads/main")
  check("lockfile one lfs entry", #lock.lfs == 1)
  check("lockfile signer", lock.signer == "alice")
end

-- A lockfile with no signature line is malformed.
local bad = lockfile.parse("repo demo/model\nref refs/heads/main "
  .. string.rep("0", 40) .. "\nsigner alice\n")
check("missing signature is malformed", bad == nil)

if failures > 0 then
  print(string.format("%d check(s) failed", failures))
  os.exit(1)
end
print("all checks passed")
