# The dependency advisories macaw_auth_ash accepts, read by ci/advisories.exs
# (dco-tek/macaw/macaw#214). Each entry is one advisory, by an id `mix hex.audit` prints
# for it, and why it does not apply or can't be acted on yet:
#
#   %{advisory: "EEF-CVE-2026-105659", reason: "..."}
#
# An entry the audit no longer reports fails the check. Prefer updating the lock.
[
  %{
    advisory: "EEF-CVE-2026-117656",
    reason:
      "assent's Sign in with Apple strategy lets the unsigned `user` callback parameter " <>
        "override the verified token's claims; fixed in assent 0.3.2, which " <>
        "ash_authentication 4.x (`< 0.3.0`) can't take. Nothing here uses the Apple " <>
        "strategy, and spec/00 §2 tells a host not to add one (macaw#214)."
  }
]
