# 00 — Overview {#ash-overview}

## 1. What macaw_auth_ash holds {#ash-holds}

<!-- surfex: class orientation -->

AshAuthentication is the strongest existing authentication library for Elixir (password, magic link, OAuth2/OIDC, API keys, passkeys, audit-log brute-force protection, maintained by the Ash core team), but adopting it means becoming an Ash client: the user is an Ash resource under an Ash domain on an Ash data layer. Seven of the family's apps are plain Ecto. So `macaw_auth` is built natively, **and** gives an Ash project a way to drop AshAuthentication in (macaw_compose#32, owner amendment of 2026-10-26). `macaw_auth_ash` is that way, in its own library, so `macaw_auth` never depends on Ash. It holds:
- **the backend,** `Macaw.Auth.Ash`: the [macaw_auth contract](https://github.com/dcoai/macaw_auth/blob/main/spec/01-contract.md#auth-contract) over a host's AshAuthentication user and token resources, with its configuration `Macaw.Auth.Ash.Config` ([01](01-backend.md)) and its sessions `Macaw.Auth.Ash.Sessions` ([02](02-sessions.md));
- **a token-resource extension,** `Macaw.Auth.Ash.TokenResource`, adding the actions sessions need ([03](03-token-resource.md));
- **the revocation announcers,** `Macaw.Auth.Ash.Notifier` and `Macaw.Auth.Ash.AnnounceRevocation`, so a token revoked through Ash directly still reaches the user's open pages ([04](04-notifier.md));
- **the other direction:** `Macaw.Auth.Ash.Strategy.Ldap`, macaw_auth's native LDAP source as an AshAuthentication strategy, so an Ash project gets that LDAP sign-in (escaping, TLS rules, group checks, diagnostics) from the one implementation. It is the strategy AshAuthentication lacks ([05](05-ldap-strategy.md)).

An Ash host keeps Ash's registration, magic links, passkeys and policies; Macaw needs only the contract.

## 2. Versions and dependencies {#ash-dependencies}

<!-- surfex: class orientation -->

- **`macaw_auth`,** from Hex: the contract, whose every callback this backend implements ([01](01-backend.md#ash-backend)): `check_config!/0`, which macaw_auth's application calls at start, so a misconfigured backend refuses boot; `session_idle_seconds/1`; `create_session/2`'s `{:error, :invalid}` for a deleted user and `complete_step/3`'s for a session gone; `change_password/3` with its proof, `:current` ([01 §2.2](01-backend.md#ash-change-password)); and the enrollment-ticket callbacks, unsupported here (§3). Also the plugs and hooks it serves, the conformance kit it runs, the LDAP source its strategy wraps, and `Macaw.Auth.announce_revoked/2`, which it added for this library's notifier (macaw_compose#53). Its native sign-in throttle is no longer used: it keeps its counts in the native backend's table ([01 §2.1](01-backend.md#ash-throttle)). Phoenix, LiveView and PubSub come through it.
- **`ash_authentication` `~> 4.15`, the stable line** (4.15.0 locked), and **`ash` `~> 3.7`** (3.37.2 locked). AshAuthentication's TOTP strategy exists only in 5.0, a release candidate when this was built; the versions were checked before the work started, and the stable line was chosen (macaw_compose#53).
- **AshAuthentication's Apple strategy is unsafe on this line.** ash_authentication 4.x requires `assent < 0.3.0`, and every assent before 0.3.2 lets the unsigned `user` parameter of a Sign in with Apple callback override the verified ID token's `sub` and `email` (EEF-CVE-2026-117656, CRITICAL), so anyone with an Apple ID can sign in as another user. This library uses no Apple strategy and acknowledges only that advisory, by its id and with its reason, in `ci/advisories_allowlist.exs` (`ci/advisories.exs` in CI fails on any other, and on an entry the audit no longer reports). A host must not add an Apple strategy to its user resource until ash_authentication allows assent 0.3.2 (macaw#214).
- **OTP applications:** `:logger`, `:crypto`, `:eldap`, `:ssl`, `:public_key`.
- **Test only:** `ash_sqlite` and `ecto_sqlite3`. The test app (`test/support`) is an Ash domain on AshSqlite: a user resource with a password strategy, the LDAP strategy and log-out-everywhere, and a token resource with this library's extension and notifier. The `:ldap` tests need macaw's OpenLDAP fixture directory and run when `MACAW_AUTH_LDAP_HOST` names it.
- **Elixir** 1.18 or newer.

It was released by git tag until v0.3.0, and on Hex from v0.3.1 (v0.1.1: the sign-in throttle and the checked session settings, macaw_compose#76; v0.2.0: macaw_auth v0.2.0's contract, the idle limit reported, a step on a revoked session refused, a deleted user's sign-in refused cleanly, macaw_compose#84; v0.2.1: a token resource without the notifier and an LDAP strategy's field that isn't an attribute refused when the configuration loads, not only warned of at compile time, macaw_compose#87; v0.3.0: macaw_auth v0.4.0's contract, the configuration checked at boot through `check_config!/0`, so any of its faults refuses to start, macaw_compose#89; v0.3.1: the first release on Hex, macaw_auth from Hex, macaw#155).

```elixir
config :macaw_auth, backend: Macaw.Auth.Ash, pubsub: MyApp.PubSub

config :macaw_auth, Macaw.Auth.Ash,
  user_resource: MyApp.Accounts.User,
  strategies: [:password, :nas],
  roles_from: :roles,
  disabled_field: :disabled_at,
  idle_days: 14
```

## 3. The second factor is pending {#ash-second-factor}

AshAuthentication 4.x has no TOTP strategy. So under this backend:
- **every user reports `second_factor: :none`,** and no session owes the step;
- **`verify_second_factor/3` refuses every code** with `{:error, :unsupported}`, and so do the enrollment-ticket callbacks (`enrollment_ticket/2`, `enrollment/2`, `enroll_second_factor/3`): no user owes enrollment, so none is given a ticket;
- **the conformance kit runs with its second-factor block pending,** saying why in every run (`"AshAuthentication 4.x has no TOTP strategy; supported when 5.0 is final"`), rather than passed by a stub ([macaw_auth 04 §3](https://github.com/dcoai/macaw_auth/blob/main/spec/04-conformance.md#auth-kit-pending)). Its fixtures refuse to make a user with a second factor other than `:none`.

The contract doesn't change when 5.0 is final; only this backend gains it. A host that needs a second factor today uses macaw_auth's native backend.

The kit's throttle test is pending too, for the throttle this backend doesn't have yet (`"no sign-in throttle of this backend's own yet (macaw_auth_ash#39)"`, [01 §2.1](01-backend.md#ash-throttle)). Its fixtures break the configuration for the kit's configuration test with an `idle_days` of 0, which `check_config!/0` refuses.

```test:ash-kit
the kit run against Macaw.Auth.Ash passes its twenty tests outside the second factor and the throttle, and reports the nine second-factor tests and the one throttle test skipped as pending, each with its reason above
```

```test:ash-unsupported
Macaw.Auth.verify_second_factor(session.id, "123456") under this backend is {:error, :unsupported}
```

## 4. Where it fits {#ash-fits}

<!-- surfex: class orientation -->

Like `macaw_auth`, it sits outside Macaw's composition model, among the host libraries ([macaw_compose 00 §4](https://github.com/dcoai/macaw/blob/main/spec/00-overview.md#overview-packaging)). The host's router uses `Macaw.Auth.Plug` and `Macaw.Auth.Live` as with any backend ([macaw_auth 02](https://github.com/dcoai/macaw_auth/blob/main/spec/02-plugs.md#auth-plug), [03](https://github.com/dcoai/macaw_auth/blob/main/spec/03-live.md#auth-live)). No Ash-based adopter exists yet, so it has no adoption proposal (macaw_compose#32).

```test:ash-plug
through Macaw.Auth.Plug, the session id the Plug session holds resolves to its user, roles and session (remote_ip kept) with no pending step
```

```test:ash-plug-revoked
through Macaw.Auth.Plug, a revoked session's request is sent to "/login" and loses the session id from the Plug session
```

## 5. Errors are values {#ash-errors-values}

**A failure is answered as a value** (#12): every public function that can fail on its input (a setting, a configuration, a sign-in's credentials, a directory's answer, a source function's result) answers `{:ok, value}`, `:ok` or `{:error, reason}`, so a caller decides what a failure means, and a sign-in never crashes because a viewer, a host or a directory sent something wrong.
- **A function raises only as the `!` twin of a value-answering one of the same name:** `Macaw.Auth.Ash.Config.get!/0` beside `get/0` and `Macaw.Auth.Ash.Config.parse!/1` beside `parse/1` ([01 §1](01-backend.md#ash-config)), and `Macaw.Auth.Ash.Strategy.Ldap.source!/1` beside `source/1` ([05 §1](05-ldap-strategy.md#ash-ldap-dsl)). A caller who wants the raise asks for it by name. The contract's `check_config!/0` ([macaw_auth 01 §2.9](https://github.com/dcoai/macaw_auth/blob/main/spec/01-contract.md#auth-backend-check-config)) is such a twin by contract: it raises what `Config.get/0` answers.
- **Nothing raises, throws or exits on input a viewer, a host's settings or a directory controls,** an implicit raise included (`Map.fetch!/2`, `hd/1`, a failed match, a `FunctionClauseError`). A fault of the strategy's own configuration met at a sign-in is loud, logged as an error, and still a value: `:misconfigured`, passed on to the next strategy. The user resource refusing a provisioned row is `:provision_failed`, final ([05 §3](05-ldap-strategy.md#ash-ldap-sign-in), [05 §4](05-ldap-strategy.md#ash-ldap-provision)).
- **What a caller's code passes** (an option such as `:now`) may be refused by a raise: that is the caller's bug, surfaced where it is written. **A callback a host supplies** (a source function, a `roles_from` function) may raise: the library never catches it with `try`/`rescue`, so the host's fault surfaces as the host's. A database failure inside Ash is not input, and surfaces as Ash raises it.
- **The guard:** `ci/raises.exs`, the Macaw family's copy (claude-tools' `macaw_ci`, vendored byte for byte), runs in CI. It fails on any `raise`, `reraise`, `throw` or `exit` in `lib/` outside `ci/raises_allowlist.exs`, and on an entry that matches no raise or whose class doesn't hold. The list holds exactly the `!` twins above (`:bang`), each with its reason. It defaults to nothing. An implicit raise can't be seen by reading the source: that is the properties' job.
- **Readers of untrusted input are proven by properties,** over generated malformed input and about 40 seeds:

```test:ash-untrusted-config
over any term, and keyword lists and maps of the configuration's keys with junk values (with and without a good user_resource), Config.parse/1 answers {:ok, _} or {:error, message}
```

```test:ash-untrusted-source
over maps of an LDAP source's keys with junk values, alone or over the test directory's map, and any term a source function answers, Strategy.Ldap.source/1 answers {:ok, _} or {:error, message}
```

```test:ash-untrusted-sign-in
over any credentials (any term, maps of junk username and password) and any remote_ip, Macaw.Auth.Ash.authenticate/2 answers {:error, _}; over any username and password, valid text or not, Strategy.Ldap.sign_in/4 answers {:ok, _} or {:error, reason, knows?}
```
