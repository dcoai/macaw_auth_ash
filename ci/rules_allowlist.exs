# The uses of a call spec/00 §4.4 bans that . keeps, read by ci/rules.exs
# (dco-tek/macaw/macaw#280). Each use names the file, the call, how many sites it allows,
# and why; a test_code entry names a file under lib/ that is test code that ships:
#
#   %{file: "test/x_test.exs", call: "Process.sleep", count: 1, reason: "..."}
#   %{test_code: "lib/x/conformance.ex", reason: "..."}
#
# More or fewer sites than `count` fail the check, so the list shrinks as uses go.
[
  %{
    file: "lib/macaw/auth/ash/config.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "Config.get/0 reads the configured Ash settings (rule 3); its removal, breaking for a host, is decided in macaw_auth_ash's removal proposal (macaw#316)"
  },
  %{
    file: "lib/macaw/auth/ash/notifier.ex",
    call: "Application.get_env",
    count: 1,
    reason:
      "announce/2 reads which backend macaw_auth is configured with (rule 3); its removal goes with Config.get/0's (macaw#316)"
  }
]
