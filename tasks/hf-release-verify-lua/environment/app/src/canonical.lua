-- Canonical JSON encoder.
--
-- Objects are Lua tables keyed by string; their keys are emitted in ascending
-- Unicode code-point order. Arrays are tables tagged with `canonical.array`.
-- Output uses compact separators, integer numbers, and one trailing newline, so
-- the same value always serializes to the same bytes.

local M = {}

M.arraymt = {}
M.null = setmetatable({}, { __name = "json.null" })

function M.array(t)
  return setmetatable(t or {}, M.arraymt)
end

local function is_array(t)
  return getmetatable(t) == M.arraymt
end

local escapes = {
  ['"'] = '\\"',
  ['\\'] = '\\\\',
  ['\b'] = '\\b',
  ['\f'] = '\\f',
  ['\n'] = '\\n',
  ['\r'] = '\\r',
  ['\t'] = '\\t',
}

local function enc_string(s)
  local escaped = s:gsub('[%c\\"]', function(c)
    return escapes[c] or string.format('\\u%04x', string.byte(c))
  end)
  return '"' .. escaped .. '"'
end

local function encode(value, out)
  if value == M.null then
    out[#out + 1] = "null"
    return
  end
  local t = type(value)
  if t == "boolean" then
    out[#out + 1] = value and "true" or "false"
  elseif t == "number" then
    out[#out + 1] = string.format("%d", value)
  elseif t == "string" then
    out[#out + 1] = enc_string(value)
  elseif t == "table" then
    if is_array(value) then
      out[#out + 1] = "["
      for i = 1, #value do
        if i > 1 then out[#out + 1] = "," end
        encode(value[i], out)
      end
      out[#out + 1] = "]"
    else
      local keys = {}
      for k in pairs(value) do keys[#keys + 1] = k end
      table.sort(keys)
      out[#out + 1] = "{"
      for i = 1, #keys do
        if i > 1 then out[#out + 1] = "," end
        out[#out + 1] = enc_string(keys[i])
        out[#out + 1] = ":"
        encode(value[keys[i]], out)
      end
      out[#out + 1] = "}"
    end
  else
    error("cannot encode value of type " .. t)
  end
end

function M.encode(value)
  local out = {}
  encode(value, out)
  return table.concat(out) .. "\n"
end

return M
