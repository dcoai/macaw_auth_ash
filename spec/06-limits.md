# 06 — Known limits {#ash-limits}

## 1. Limits of this release {#ash-known}

Known when v0.1.0 was released (macaw_compose#53):
- **No second factor.** AshAuthentication 4.x has none; the backend refuses every code and the kit's block is pending until 5.0 is final ([00 §3](00-overview.md#ash-second-factor)).
- **`must_change_password` isn't mapped:** every user reports false, so no session owes a password change under this backend. The contract's step exists ([macaw_auth 01 §4](https://github.com/dcoai/macaw_auth/blob/main/spec/01-contract.md#auth-steps)); nothing configures a field for it.
- **No generator for the host's resources.** A host writes its user and token resources itself, with the extension, the notifier, a unique identity on the username, and the fields it names in the configuration; the test app's are the worked example.
- **An extra token per password sign-in.** AshAuthentication 4.15's password sign-in always signs a token; `Macaw.Auth.Ash` revokes it at once, quietly ([01 §2](01-backend.md#ash-authenticate)), so each password sign-in leaves a revocation row in the token resource until the expunger removes it at the token's expiry.
- **A reset's own sign-in token is revoked with the rest.** Under `apply_on_password_change?`, the sign-in token AshAuthentication's `reset_password_with_token` signs is stored before the password change revokes the user's stored tokens, so it is revoked at once (AshAuthentication's behavior). It is no Macaw session, and nothing here uses it: a host signs the user in through `Macaw.Auth` after a reset, as after any password change ([04 §3](04-notifier.md#ash-announce-call)).
- **What the directory says beyond the username, roles and display name isn't stored** ([05 §4](05-ldap-strategy.md#ash-ldap-provision)).

```test:ash-reset-token-revoked
with apply_on_password_change?, the sign-in token a password reset signs is revoked when the reset completes, and no page is told of it
```

```test:ash-must-change-unmapped
every user under this backend reports must_change_password false, and a fresh session's pending step is nil
```

## 2. Gaps found writing this spec {#ash-gaps}

<!-- surfex: class history -->

None open. The four found in v0.1.0 (no sign-in throttle, the `token_lifetime` ≥ `idle_days` rule unchecked, `idle_days` unbounded, a session for a deleted user raising) were fixed in v0.1.1 (macaw_compose#76): [01 §2.1](01-backend.md#ash-throttle), [01 §1](01-backend.md#ash-config), [02 §1](02-sessions.md#ash-sessions-token). The deleted user's refusal still ended in a `MatchError` in `Macaw.Auth.Plug.log_in/3`, whose contract allowed no error, until macaw_auth v0.2.0 gave `create_session/2` one; v0.2.0 of this library takes it (macaw_compose#84), and the plug now goes back to sign in ([02 §1](02-sessions.md#ash-sessions-token)). Adopting surfex found two more (macaw_compose#86): a token resource without the notifier, and an LDAP strategy's field that isn't an attribute, were only warned of at compile time, since Spark reports a verifier's error as a warning, so a disabled field that isn't one let a disabled user in. v0.2.1 refuses both when the configuration loads (macaw_compose#87): [03 §2](03-token-resource.md#ash-token-verifier), [05 §1](05-ldap-strategy.md#ash-ldap-dsl). It first loaded at the first sign-in or session lookup, so a misconfigured host started and failed there; v0.3.0, on macaw_auth v0.4.0, checks it at boot, and such a host refuses to start (macaw_compose#89): [01 §1](01-backend.md#ash-config).
