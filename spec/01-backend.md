# 01 — The backend {#ash-backend}

`Macaw.Auth.Ash` implements every `Macaw.Auth.Backend` callback ([macaw_auth 01 §2](https://github.com/dcoai/macaw_auth/blob/main/spec/01-contract.md#auth-backend)) over a host's AshAuthentication user and token resources:

| Callback | Implemented by |
|---|---|
| `authenticate/2` | `Macaw.Auth.Ash.authenticate/2`: the configured strategies, in order (§2) |
| `create_session/2`, `fetch_session/2`, `fetch_session_by_id/2`, `list_sessions/2`, `revoke_sessions/2`, `complete_step/3` | `Macaw.Auth.Ash.Sessions` ([02](02-sessions.md)) |
| `session_idle_seconds/1` | `Macaw.Auth.Ash.session_idle_seconds/1`: `idle_days` × 86 400, the limit sessions expire by ([02 §3](02-sessions.md#ash-sessions-idle)) |
| `change_password/3` | `Macaw.Auth.Ash.PasswordChange.change/3`: a user's own change, proven by the current password (§2.2) |
| `verify_second_factor/3`, `enrollment_ticket/2`, `enrollment/2`, `enroll_second_factor/3` | `{:error, :unsupported}` always ([00 §3](00-overview.md#ash-second-factor)) |
| `check_config!/0` | `Macaw.Auth.Ash.check_config!/0`: `Macaw.Auth.Ash.Config.get!/0`, the whole check, at boot (§1) |

**Every read and write is made with `authorize?: false`:** this is the authentication layer itself, before there is an actor to authorize.

## 1. Configuration {#ash-config}

`config :macaw_auth, Macaw.Auth.Ash, …`, read and checked by `Macaw.Auth.Ash.Config.get/0` (which is `Macaw.Auth.Ash.Config.parse/1` of the application's setting) **on every call,** not cached: it is a handful of lookups, and a host or a test that changes it sees the change at once. **A fault is a value:** `get/0` and `parse/1` answer `{:ok, config}`, or `{:error, message}` naming the first fault, `"config :macaw_auth, Macaw.Auth.Ash: <fault>"`. Settings that aren't a keyword list are a fault like any other, never a raise, and so is an Ash resource that isn't AshAuthentication's (it names no token resource and has no strategy). **`get!/0` and `parse!/1` are their twins** ([00 §5](00-overview.md#ash-errors-values)): each raises `ArgumentError` with that message exactly where its value twin answers it, for a host's boot, where a fault is a deployment bug, not a refusal. The library's own readers (sign-in, sessions, the notifier) call `get!/0`, on a configuration boot has checked.

**It is checked at boot.** `Macaw.Auth.Ash.check_config!/0`, the contract's `check_config!/0` ([macaw_auth 01 §2.9](https://github.com/dcoai/macaw_auth/blob/main/spec/01-contract.md#auth-backend-check-config)), runs `get!/0`, so every check below (the resources, the strategies and their LDAP fields, the notifier, `idle_days` and the token lifetime) is made, and returns `:ok`; macaw_auth's application calls it when it starts with `backend: Macaw.Auth.Ash`. So **a misconfigured host refuses to start, the `ArgumentError` naming the fault,** rather than starting and failing at its first sign-in; and the configuration is still read on every call after.

| Key | What | Default | Checked |
|---|---|---|---|
| `user_resource` | the host's user resource | required | an Ash resource |
| `token_resource` | the token resource | the user resource's (`authentication_tokens_token_resource`) | an Ash resource **with the `Macaw.Auth.Ash.TokenResource` extension and `Macaw.Auth.Ash.Notifier` among its notifiers** ([03](03-token-resource.md), [03 §2](03-token-resource.md#ash-token-verifier)) |
| `domain` | the Ash domain the calls use | the user resource's | an Ash domain |
| `strategies` | AshAuthentication strategy names on the user resource, tried in order (§2) | `[:password]` | a non-empty list; each a password strategy or a `Macaw.Auth.Ash.Strategy.Ldap` |
| `strategy` | one strategy name, in place of `strategies` | | not both |
| `roles_from` | an attribute holding a list of strings, or `{module, function}` called with the user record | `:roles` | an attribute of the user resource, or `function/1` exported |
| `username_field` | the attribute the contract's `username` is read from | the first strategy's `identity_field` | an attribute |
| `display_name_field` | the attribute for `display_name` | none | an attribute |
| `source_field` | the attribute naming the owning source | none: every user is `"local"` | an attribute |
| `disabled_field` | a boolean or timestamp attribute: set means disabled | none | an attribute |
| `must_change_password_field` | a boolean attribute: `true` means the user owes a password change (§3), cleared by one (§2.2) | none: no user owes one | an attribute |
| `password_change_action` | the user resource's update action a password change writes its hash through (§2.2) | the primary update action | an update action of the user resource; **required when a password strategy is configured and there is no primary update action** |
| `idle_days` | how long a session may go unused ([02 §3](02-sessions.md#ash-sessions-idle)) | 14 | an integer from 1 to 3650 (as the native backend's `session_idle_days`), **and no longer than the user resource's `token_lifetime`** (below) |

And the user resource needs **a single-attribute primary key:** sessions name their user by the subject's one primary-key value; and **every LDAP strategy on it, whether or not `strategies` names it, must name attributes of it** in its field options ([05 §1](05-ldap-strategy.md#ash-ldap-dsl)): AshAuthentication's plug signs in through such a strategy either way, and a disabled field that isn't an attribute would let a disabled user in.

**The token lifetime outlasts the idle period.** The user JWT's expiry is a session's absolute limit ([02 §3](02-sessions.md#ash-sessions-idle)), so a `token_lifetime` shorter than `idle_days` would end sessions before they are idle. `parse!/1` reads the user resource's lifetime (`AshAuthentication.Info.authentication_tokens_token_lifetime/1`, `{amount, :days | :hours | :minutes | :seconds}` once AshAuthentication's transformer has made a bare integer hours) and refuses one shorter than `idle_days` × 86 400 seconds, naming both values; equal is accepted.

The faults read: `"the settings are not a keyword list"`, `"unknown keys [:color_scheme]"`, `"user_resource is required"`, `"user_resource: <m> is not an Ash resource"`, `"token_resource is required (<user> names none)"`, `"token_resource <m> needs the Macaw.Auth.Ash.TokenResource extension"`, `"token_resource <m> needs Macaw.Auth.Ash.Notifier among its notifiers"`, `"domain is required (<user> names none)"`, `"domain: <v> is not an Ash domain"`, `"set one of strategy (a name) or strategies (a non-empty list)"`, `"strategy :nope is not on <user>"`, `"strategy :x is a <struct>"` (a strategy of another kind), `"user_resource needs a single-attribute primary key, not [...]"`, `"<key>: :nope is not an attribute of <user>"`, `"strategy :corp's disabled_field: :locked_at is not an attribute of <user>"` (any of an LDAP strategy's field options), `"password_change_action is required (<user> has no primary update action for a password change to write through)"`, `"password_change_action: :nope is not an update action of <user>"`, `"roles_from: M.f/1 is not defined"`, `"roles_from: <v> is neither an attribute nor {module, function}"`, `"idle_days: 0 is not an integer from 1 to 3650"`, and `"idle_days: 31 is longer than <user>'s token_lifetime {30, :days}: sessions would end at the token's expiry before they are idle; set token_lifetime to at least 31 days, or idle_days to at most 30"` (the last clause left out when the lifetime is under a day).

```test:ash-check-config-boot
with backend: Macaw.Auth.Ash and idle_days 0, :macaw_auth refuses to start, the ArgumentError "config :macaw_auth, Macaw.Auth.Ash: idle_days: 0 is not an integer from 1 to 3650"; with the test app's configuration, Macaw.Auth.Ash.check_config!/0 is :ok and :macaw_auth starts
```

```test:ash-config-faults
parse!/1 with strategies: [:nope], an unknown key :color_scheme, disabled_field: :nope and idle_days: 0 each raises ArgumentError naming the fault
```

```test:ash-config-values
parse/1 answers {:ok, config} for the test app's settings and {:error, message} for each fault, the message parse!/1 raises; settings that aren't a keyword list (a map, an atom, [1]) are {:error, "config :macaw_auth, Macaw.Auth.Ash: the settings are not a keyword list"}; get/0 is {:ok, config} for the application's setting and {:error, message} after a faulty one, where get!/0 raises ArgumentError with that message
```

```test:ash-config-idle-bounds
idle_days 0, 3651, 14.5 and "14" each raise ArgumentError "idle_days: <v> is not an integer from 1 to 3650"; idle_days 1 is accepted
```

```test:ash-config-token-lifetime
with the test user resource's token_lifetime {30, :days}, idle_days 30 is accepted and idle_days 31 raises ArgumentError naming 31 and {30, :days}
```

```test:ash-config-defaults
parse!(user_resource: User) takes the token resource and domain from the user resource, the :password strategy, and username_field :username (the strategy's identity field)
```

```test:ash-config-password-change
parse!(user_resource: User) takes password_change_action :update (the primary update action) and must_change_password_field nil; password_change_action: :disable is accepted and :read and :nope are refused naming it; must_change_password_field: :nope is refused; a user resource without a primary update action is refused under the :password strategy, naming password_change_action, and accepted under an LDAP strategy alone, with password_change_action nil
```

## 2. Signing in {#ash-authenticate}

`Macaw.Auth.Ash.authenticate/2` checks `%{username: _, password: _}` against the configured strategies, in order: `{:ok, %Macaw.Auth.User{}}`, or `{:error, :invalid_credentials | :disabled}`. The contract's options, `:remote_ip` and `:now`, are accepted and unused: there is no throttle to key or time (§2.1). Any value of either, a malformed address tuple included, is never a crash.
- **The username is trimmed;** the password is passed as given (AshAuthentication's own arguments are Ash strings, which it trims at registration and sign-in alike, so a password with surrounding spaces still matches).
- **An empty username or password** (or a missing or non-string one, or credentials that aren't a map at all) never reaches a strategy: a hash's time is spent against nothing (the first password strategy's `hash_provider.simulate/0`, when there is one) and the refusal is `:invalid_credentials`.
- **The first strategy that knows the user decides,** as macaw_auth's native sources do ([macaw_auth 06 §2](https://github.com/dcoai/macaw_auth/blob/main/spec/06-native-sources.md#auth-chain)): its acceptance signs the user in; its refusal is final, so a wrong password never falls through to the next strategy, or one account's password could be tried against another's; a strategy that doesn't know the user passes the attempt on. With none knowing the user, the last refusal stands.
  - **A password strategy** runs AshAuthentication's sign-in action (`AshAuthentication.Strategy.action(strategy, :sign_in, %{identity => username, password_field => password})`). On a refusal, **it knows the user when a row with that identity has a hashed password** (an LDAP-provisioned row has none, so the attempt passes on to the directory).
  - **An LDAP strategy** runs `Macaw.Auth.Ash.Strategy.Ldap.sign_in/4` ([05 §3](05-ldap-strategy.md#ash-ldap-sign-in)), whose refusals say whether they are final.
- **A disabled user** (`disabled_field` set) **is refused `:disabled`, only after the right password,** so the refusal tells a guesser nothing; a wrong password for them is `:invalid_credentials`.
- **One refusal otherwise:** a wrong password and an unknown user are both `:invalid_credentials`, and **take the same time:** AshAuthentication's password sign-in hashes against nothing when no user matches (`hash_provider.simulate/0`), as it hashes against the user's hash for a wrong password. A provisioning refusal (`:username_taken`) is `:invalid_credentials` too.

**The token AshAuthentication's sign-in signs is revoked at once.** AshAuthentication 4.15's password sign-in always signs a user token for the user it accepts (its preparation has no way to ask for none). The session is `create_session/2`'s ([02](02-sessions.md)), so that token is revoked immediately, quietly (the notifier ignores it, [04 §1](04-notifier.md#ash-notifier)): it never leaves `authenticate/2`, and revoked it is no credential even to AshAuthentication. Each password sign-in therefore leaves one revocation row in the token resource until the expunger removes it ([06](06-limits.md#ash-limits)).

Every attempt emits `[:macaw_auth, :ash, :authenticate]` with `%{count: 1}` and `%{result: :ok | :error, reason, strategy: name | nil, user_id: id | nil}` (`reason` the strategy's own, `:empty` for an empty field, `:disabled`); **never the username or password.**

```test:ash-authenticate-fields
a user with roles ["admin", "viewer"] and display name "Ada" signs in as %Macaw.Auth.User{username: <theirs>, display_name: "Ada", roles: ["admin", "viewer"], source: "local", disabled: false, second_factor: :none}
```

```test:ash-authenticate-disabled
a disabled user is {:error, :disabled} with the right password and {:error, :invalid_credentials} with a wrong one
```

```test:ash-authenticate-empty
an empty password, an empty username, %{} and %{username: 1} are each {:error, :invalid_credentials}, after one hash verification against nothing (simulate/0)
```

```test:ash-authenticate-trim
the username with surrounding spaces signs in; the password with surrounding spaces signs in (AshAuthentication trims it); the password upper-cased is :invalid_credentials
```

```test:ash-authenticate-timing
a wrong password does one hash verification (valid?/2) and an unknown user one against nothing (simulate/0): the same bcrypt work, checked by what runs, never by timing (#1)
```

```test:ash-authenticate-discarded-token
after a password sign-in, the token resource holds one row, purpose "revocation", the user has no sessions, and a subscriber hears nothing
```

### 2.1 The throttle {#ash-throttle}

**Sign-in failures are not throttled** ([06 §1](06-limits.md#ash-known)). Until macaw_auth's native backend kept its counts in a table of its own, this backend used the native throttle, `Macaw.Auth.Native.Throttle` ([macaw_auth 10](https://github.com/dcoai/macaw_auth/blob/main/spec/10-native-throttle.md#auth-throttle)), as it was. That throttle now reads and writes `macaw_auth_throttle` through the native backend's repo and finds accounts in `macaw_auth_users`, neither of which an Ash host has. So `authenticate/2` calls nothing of it, and every attempt is checked, however many failed before it. A throttle of this backend's own, with the native one's keys, backoff, cap and sweep, is macaw_auth_ash#39. The conformance kit runs with its throttle test pending, saying so ([00 §3](00-overview.md#ash-second-factor)). Meanwhile a host that needs one limits its sign-in route's request rate (`Macaw.Plug.RateLimit`, macaw_host).

```test:ash-no-throttle
six wrong passwords from 192.0.2.1 at t0: each is :invalid_credentials, never :throttled, and the right password from 192.0.2.1 at t0 signs in
```

```test:ash-bad-address
a :remote_ip that isn't an address ({999, 1, 1, 1}, an integer, a list) signs the user in as no address does, never a crash
```

### 2.2 A password change {#ash-change-password}

`Macaw.Auth.Ash.change_password/3` (`user_id`, `password`, `opts`), the contract's ([macaw_auth 01 §2](https://github.com/dcoai/macaw_auth/blob/main/spec/01-contract.md#auth-backend)), is a user's own change, by `Macaw.Auth.Ash.PasswordChange.change/3`: `:ok`, or `{:error, reason}`, never a raise. The checks run in this order, and the first that fails answers:
- **No password strategy configured:** `:not_local`. This backend holds no passwords then.
- **The new password** is refused before anything is read: `:no_password` when it is empty or not a string; `:password_nul` when it holds a NUL byte; `:password_too_long` when it is longer than the first password strategy's hash provider reads. That limit is the provider's `max_bytes/0` where it exports one (as macaw_auth's hashers do), 72 bytes for AshAuthentication's `BcryptProvider`, and none otherwise. A password is never silently shortened.
- **The user:** `:not_found` for an id the user resource doesn't have, or one that can't be its primary key; `:not_local` for a user without a password hash (a directory user's row).
- **The proof, `:current`. No session alone changes a password** (macaw_auth#60). It is the user's current password, checked by the strategy's `hash_provider.valid?/2` as a sign-in checks it, or `:owed`, believed only of a user whose `must_change_password_field` is `true`. With neither, or with a wrong one: `:invalid_credentials`, and nothing changes.
- **The write.** The new hash (the provider's `hash/1`) is written through `password_change_action` ([§1](#ash-config)), with `must_change_password_field` set to `false` when one is configured. It goes through the user resource's own action, so the host's changes and notifiers run on it. A refusal by the action is `:invalid`.
- **The other sessions.** Every other session of the user's is revoked, and the one `:except` names is kept. The ids revoked are announced (`Macaw.Auth.announce_revoked/2`), unless `announce: false`.

**Under `apply_on_password_change?` the kept session is kept too.** That option makes AshAuthentication revoke every stored token of a user whose hash changes, inside the write, through the token resource's `revoke_all_stored_for_subject`, the changing session's included. The write's actor is `%Macaw.Auth.Ash.PasswordChange{keep: session_id}`, and AshAuthentication runs that revocation with the same actor. `Macaw.Auth.Ash.SpareSession`, which `Macaw.Auth.Ash.TokenResource` adds to that action ([03 §1](03-token-resource.md#ash-token-actions)), leaves out the row with that `jti`. The revocation announces what it revoked ([04 §3](04-notifier.md#ash-announce-call)), and the change's own revocation then finds nothing more. Any other actor, or none, revokes as before. The actor authorizes nothing: every call is made with `authorize?: false`.

```test:ash-change-password-kept
a user with two sessions changes their password with current: the old one, except: the first: :ok; the first session resolves, the second is :invalid and a subscriber is told its id once; the new password signs in and the old one is :invalid_credentials
```

```test:ash-change-password-refusals
"" and nil are :no_password, a password with a NUL byte :password_nul, 73 bytes :password_too_long (72 accepted), an unknown id and "not-a-uuid" :not_found, a provisioned row with no hash :not_local, and no proof, a wrong password and :owed for a user owing nothing :invalid_credentials; each leaves the old password signing in and the sessions live
```

```test:ash-change-password-owed
a user with must_change_password true owes :password_change; :owed changes their password and clears the field, so they owe nothing; :owed again is :invalid_credentials
```

```test:ash-change-password-spare
with apply_on_password_change? (the test user's), the change's write leaves the kept session live and revokes the rest; a revocation through revoke_all_stored_for_subject with any other actor, or none, revokes the kept session's row too
```

## 3. The user {#ash-to-user}

`Macaw.Auth.Ash.to_user/2` (`record`, `config`) makes a user record the contract's `%Macaw.Auth.User{}`:
- `id`: the primary key's value;
- `username`: `username_field`'s value, as a string;
- `display_name`: `display_name_field`'s, or nil;
- `source`: `source_field`'s, else `"local"`;
- `roles`: `roles_from`'s attribute, or `module.function(record)`; nil is `[]`;
- `disabled`: true when `disabled_field` holds anything but nil or false (true, or any timestamp);
- `must_change_password`: true only when `must_change_password_field` is configured and holds `true`, so the user's sessions owe a password change (`Macaw.Auth.pending_step/2`) until one clears it (§2.2);
- `second_factor`: `:none` ([00 §3](00-overview.md#ash-second-factor)); `extra`: `%{}`.

```test:ash-must-change-mapped
with must_change_password_field :must_change_password, a user whose field is true signs in with must_change_password true and a fresh session's pending step is :password_change; with the field false, or no field configured, it is false and nil
```

```test:ash-roles-function
with roles_from: {M, :shouted} upper-casing the record's roles, a user with ["viewer"] signs in with roles ["VIEWER"]
```
