# The raises macaw_auth_ash keeps, read by ci/raises.exs (#12, spec/00 §5). Each entry
# names one function that raises, its class and why:
#
#   %{at: {Module, :fun, arity}, class: :bang | :compile | :mix_task | :invariant, reason: "..."}
#
# A raise outside the list fails the check, and so does an entry that matches no raise.
# Prefer answering a value.
[
  %{
    at: {Macaw.Auth.Ash.Config, :get!, 0},
    class: :bang,
    reason:
      "get/0's twin, for a host's boot: check_config!/0 calls it, so a misconfigured host refuses to start, and the library's readers after, on a configuration boot checked"
  },
  %{
    at: {Macaw.Auth.Ash.Config, :parse!, 1},
    class: :bang,
    reason: "parse/1's twin, for a host or a test that wants the raise; nothing in lib/ calls it"
  },
  %{
    at: {Macaw.Auth.Ash.Strategy.Ldap, :source!, 1},
    class: :bang,
    reason:
      "source/1's twin, for a host checking its directory's settings; sign_in/4 uses source/1 and never raises"
  }
]
