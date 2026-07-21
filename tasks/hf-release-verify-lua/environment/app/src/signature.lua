-- Ed25519 signature verification via openssl.
--
-- The detached signature is base64 in the lockfile; it is decoded and checked
-- against the signed payload with the maintainer's PEM public key. openssl is
-- driven through the safe-exec helper so no untrusted bytes reach a shell.

local shellsafe = require("shellsafe")

local M = {}

local function write_file(path, data)
  local f = assert(io.open(path, "wb"))
  f:write(data)
  f:close()
end

-- Verify `signature_b64` (base64 Ed25519) over `payload` using the public key at
-- `pubkey_path`. Returns true only when openssl confirms the signature.
function M.verify(pubkey_path, payload, signature_b64)
  local base = os.tmpname()
  local payload_file = base .. ".payload"
  local b64_file = base .. ".b64"
  local sig_file = base .. ".sig"

  write_file(payload_file, payload)
  write_file(b64_file, signature_b64)

  shellsafe.capture({ "openssl", "base64", "-d", "-A", "-in", b64_file, "-out", sig_file })
  local _, code = shellsafe.capture({
    "openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pubkey_path,
    "-rawin", "-in", payload_file, "-sigfile", sig_file,
  })

  os.remove(payload_file)
  os.remove(b64_file)
  os.remove(sig_file)
  os.remove(base)

  return code == 0
end

return M
