local plugin = "plugin" .. package.config:sub(1, 1) .. "init.lua"

local function check_share(platform, listeners, principal_transport, transport, address)
  local share
  local invoked = false
  local env = setmetatable({
    package = { config = platform },
    io = { open = function() return { close = function() end } end },
    rex = {
      action = function(action)
        if action.name == "devtunnel_share" then share = action.run end
      end,
      call = function(method)
        if method == "client.list" then
          return { clients = { { client_id = "test", principal = { transport = principal_transport } } } }
        end
        assert(method == "server.status", method)
        return { listeners = listeners }
      end,
      exec = function(argv)
        local expected = { "fake-helper", "--json", "share", "--transport", transport, "--socket", address }
        assert(table.concat(argv, "\0") == table.concat(expected, "\0"), table.concat(argv, " "))
        invoked = true
        return { ok = true, stdout = "" }
      end,
    },
  }, { __index = _G })
  assert(loadfile(plugin, "t", env))().setup({ helper = "fake-helper" })
  local ok, result = pcall(share, { client_id = "test" }, {})
  if transport then
    assert(ok, result)
    assert(result.ok and invoked)
  else
    assert(not ok and result:find("local Rex client", 1, true) and not invoked)
  end
end

local pipe = [[\\.\pipe\rex test]]
local unix = { transport = "unix", primary = true, addresses = { "/tmp/rex test.sock" } }
local named_pipe = { transport = "named_pipe", primary = true, addresses = { pipe } }
check_share("\\", { unix, named_pipe }, "pipe", "pipe", pipe)
check_share("\\", { named_pipe }, "named_pipe", "pipe", pipe)
check_share("\\", { { transport = "pipe", addresses = { pipe } } }, "pipe", "pipe", pipe)
check_share("/", { named_pipe, unix }, "unix", "unix", unix.addresses[1])
check_share("\\", { named_pipe }, "tcp")
