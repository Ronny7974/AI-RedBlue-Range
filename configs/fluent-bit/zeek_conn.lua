local default_fields = {
  "ts",
  "uid",
  "id.orig_h",
  "id.orig_p",
  "id.resp_h",
  "id.resp_p",
  "proto",
  "service",
  "duration",
  "orig_bytes",
  "resp_bytes",
  "conn_state",
  "local_orig",
  "local_resp",
  "missed_bytes",
  "history",
  "orig_pkts",
  "orig_ip_bytes",
  "resp_pkts",
  "resp_ip_bytes",
  "tunnel_parents",
  "ip_proto"
}

local fields = default_fields
local unset_field = "-"
local empty_field = "(empty)"
local separator = "\t"

local type_map = {
  ["ts"] = "double",
  ["uid"] = "string",
  ["id.orig_h"] = "addr",
  ["id.orig_p"] = "port",
  ["id.resp_h"] = "addr",
  ["id.resp_p"] = "port",
  ["proto"] = "enum",
  ["service"] = "string",
  ["duration"] = "double",
  ["orig_bytes"] = "count",
  ["resp_bytes"] = "count",
  ["conn_state"] = "string",
  ["local_orig"] = "bool",
  ["local_resp"] = "bool",
  ["missed_bytes"] = "count",
  ["history"] = "string",
  ["orig_pkts"] = "count",
  ["orig_ip_bytes"] = "count",
  ["resp_pkts"] = "count",
  ["resp_ip_bytes"] = "count",
  ["tunnel_parents"] = "set_string",
  ["ip_proto"] = "count"
}

local function split_with_empty(input, sep)
  local out = {}
  local start = 1
  local i = 1
  local len = #input
  while i <= len do
    if input:sub(i, i) == sep then
      table.insert(out, input:sub(start, i - 1))
      start = i + 1
    end
    i = i + 1
  end
  table.insert(out, input:sub(start))
  return out
end

local function is_unset(v)
  return v == nil or v == "" or v == unset_field or v == empty_field
end

local function to_bool(v)
  if v == "T" then
    return true
  end
  if v == "F" then
    return false
  end
  return nil
end

local function to_number(v)
  local n = tonumber(v)
  if n == nil then
    return nil
  end
  return n
end

local function to_set_string(v)
  if v:find(",") then
    local arr = {}
    for item in string.gmatch(v, "([^,]+)") do
      table.insert(arr, item)
    end
    return arr
  end
  return v
end

local function update_fields_from_header(line)
  if line:sub(1, 7) == "#fields" then
    local header = line:sub(9)
    fields = split_with_empty(header, separator)
    return true
  end
  if line:sub(1, 10) == "#separator" then
    local v = line:sub(12)
    if v == "\\x09" then
      separator = "\t"
    end
    return true
  end
  if line:sub(1, 12) == "#empty_field" then
    empty_field = line:sub(14)
    return true
  end
  if line:sub(1, 12) == "#unset_field" then
    unset_field = line:sub(14)
    return true
  end
  return false
end

local function map_record(cols)
  local out = {}
  local use_fields = fields or default_fields
  for i, name in ipairs(use_fields) do
    local raw = cols[i]
    if not is_unset(raw) then
      local out_key = name:gsub("%.", "_")
      local t = type_map[name]
      if t == "count" or t == "port" or t == "double" then
        local n = to_number(raw)
        if n ~= nil then
          out[out_key] = n
        end
      elseif t == "bool" then
        local b = to_bool(raw)
        if b ~= nil then
          out[out_key] = b
        end
      elseif t == "set_string" then
        out[out_key] = to_set_string(raw)
      else
        out[out_key] = raw
      end
    end
  end
  return out
end

function parse_zeek_conn(tag, timestamp, record)
  local line = record["log"]
  if line == nil then
    return -1
  end

  if line:sub(1, 1) == "#" then
    update_fields_from_header(line)
    return -1
  end

  local cols = split_with_empty(line, separator)
  local new_record = map_record(cols)

  local ts_val = new_record["ts"]
  if ts_val ~= nil then
    local sec = math.floor(ts_val)
    local msec = math.floor((ts_val - sec) * 1000 + 0.5)
    new_record["@timestamp"] = os.date("!%Y-%m-%dT%H:%M:%S", sec) .. string.format(".%03dZ", msec)
    return 1, sec, new_record
  end

  return 1, timestamp, new_record
end
