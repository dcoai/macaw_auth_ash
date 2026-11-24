# 05 — The LDAP strategy {#ash-ldap}

`Macaw.Auth.Ash.Strategy.Ldap` is a directory sign-in as an AshAuthentication custom strategy: macaw_auth's `Macaw.Auth.Native.Source.Ldap` ([macaw_auth 07](https://github.com/dcoai/macaw_auth/blob/main/spec/07-native-ldap.md#auth-ldap): its RFC 4514 and filter escaping, its TLS rules with `allow_plaintext: false`, its group checks and role mapping) on an Ash user resource, which it provisions at a user's first sign-in. AshAuthentication has no LDAP strategy; this is the one implementation, used from Ash.

## 1. The DSL {#ash-ldap-dsl}

The user resource takes the extension, and names the strategy among its `strategies`:

```elixir
use Ash.Resource, extensions: [AshAuthentication, Macaw.Auth.Ash.Strategy.Ldap], ...

authentication do
  strategies do
    ldap :nas do
      source {MyApp.Directory, :nas, []}
      identity_field :username
      roles_field :roles
      source_field :source
      display_name_field :display_name
      disabled_field :disabled_at
    end
  end
end
```

| Option | What | Default |
|---|---|---|
| name (the argument) | the strategy's name, and the source's | `:ldap` |
| `source` (required) | the directory's configuration, as a native LDAP source's ([macaw_auth 07 §1](https://github.com/dcoai/macaw_auth/blob/main/spec/07-native-ldap.md#auth-ldap-config)): a map, or `{module, function, args}` returning one | |
| `identity_field` | the attribute the directory's username goes in | `:username` |
| `roles_field` | the attribute (a list of strings) of roles | `:roles` |
| `source_field` | the attribute naming which source owns the row | `:source` |
| `display_name_field` | the attribute for the directory's display name | none |
| `disabled_field` | a boolean or timestamp attribute: set means refused | none |
| `sign_in_action_name` | | `sign_in_with_<name>` |
| `provision_action_name` | | `provision_with_<name>` |
| `refresh_action_name` | | `refresh_with_<name>` |

The strategy is the struct `%Macaw.Auth.Ash.Strategy.Ldap{}` with these fields, plus the `resource` and `strategy_module` AshAuthentication fills. **Every named field must be an attribute of the resource.** A field that isn't one is:
- **warned of at compile time:** the strategy's verifier reports a DSL error at `[:authentication, :strategies, <name>, <option>]`, `"<field> is not an attribute of this resource"`. Spark reports a verifier's error as a compile warning, so the resource still compiles unless the build treats warnings as errors. The identity, roles, source and display name fields fail to compile outright when the strategy builds its provision and refresh actions (§2): Ash's own accept check refuses them first, with a DSL error at `[:actions, <action>, :accept]`, `"Cannot accept [<field>], because they are not attributes."`. A resource that defines those actions itself leaves them to the warning;
- **refused at boot,** whatever the build flags were: `Macaw.Auth.Ash.Config` ([01 §1](01-backend.md#ash-config)) checks **every LDAP strategy on the user resource, whether or not `strategies` names it** (AshAuthentication's plug signs in through it either way), and refuses it, `"config :macaw_auth, Macaw.Auth.Ash: strategy :<name>'s <option>: <field> is not an attribute of <resource>"` (a value from `parse/1`, an `ArgumentError` from `parse!/1` and `get!/0`), when it loads, which it first does at boot, through macaw_auth's application calling the backend's `check_config!/0`; so a host configured with such a resource refuses to start. The backend loads its configuration on every call after, so no sign-in or session lookup runs under such a resource;
- **never read as unset at sign-in,** where nothing checked the strategy (a sign-in through AshAuthentication alone): provisioning refuses a field the record lacks, `:provision_failed` (§4).

**The source is read at each sign-in** (`Macaw.Auth.Ash.Strategy.Ldap.source/1`): the map, or the function's result, a map or a keyword list, with `type: :ldap` and `name` defaulting to the strategy's name, parsed as a native source: `{:ok, source}`, or `{:error, message}`, `"LDAP strategy <name>: <fault>"`. A function's result that is neither is a fault too, and so is a setting named by anything but an atom or a string, a nested one (`groups`, `role_mapping`) included. A function that raises is the host's, never caught. `source!/1` is its twin, raising `ArgumentError` with that message ([00 §5](00-overview.md#ash-errors-values)). **Prefer the function:** a map in the resource is fixed when it compiles, and a host's directory and its service password belong to the runtime (`bind_password: {:env, "VAR"}` is resolved at sign-in either way). **A configuration fault at sign-in is a deployment bug, not the visitor's:** `sign_in/4` logs its message at error level and answers `{:error, :misconfigured, false}`, so `Macaw.Auth.Ash`'s chain passes it on, as it does an unreachable directory, and a local account still signs in. It never raises.

```test:ash-ldap-fields
a strategy :corp whose disabled_field :locked_at isn't an attribute compiles with the verifier's warning at [:authentication, :strategies, :corp, :disabled_field], ":locked_at is not an attribute of this resource"; Config.parse! raises ArgumentError "strategy :corp's disabled_field: :locked_at is not an attribute of <resource>", with strategies naming :corp and with the default [:password] alike
```

```test:ash-ldap-fields-boot
with backend: Macaw.Auth.Ash and a user resource whose LDAP strategy :corp has a disabled_field :locked_at that isn't an attribute, :macaw_auth refuses to start, the ArgumentError "strategy :corp's disabled_field: :locked_at is not an attribute of <resource>"
```

```test:ash-ldap-fields-accepted
with the resource defining its provision and refresh actions, an identity, roles, source or display name field that isn't an attribute is warned of at its option's path, and Config.parse! raises ArgumentError "strategy :corp's <option>: <field> is not an attribute of <resource>"; with the strategy building those actions, the resource fails to compile with Ash's DslError "Cannot accept [<field>]"
```

```test:ash-ldap-plaintext
a strategy whose source has starttls: false and no allow_plaintext is {:error, :misconfigured, false} at sign_in/4, with an error logged matching "allow_plaintext"; source/1 is {:error, message} matching "LDAP strategy nas: " and "allow_plaintext", and source!/1 raises ArgumentError with that message
```

```test:ash-ldap-source-shape
a source function answering something neither a map nor a keyword list (an atom, a list of integers) is {:error, "LDAP strategy nas: the source is neither a map nor a keyword list"} (or "… a list that isn't a keyword list"), and a map with a key that is neither an atom nor a string, at the top or in a nested setting such as groups, from a map or a keyword list, is "… the source's settings are named by atoms or strings", from source/1, and sign_in/4 is {:error, :misconfigured, false}; a keyword list is read as the map
```

## 2. The actions it builds {#ash-ldap-actions}

Unless the resource defines them already:
- **`sign_in_with_<name>`:** a generic action taking `username` (a string) and `password` (a sensitive string), returning the user record (`Macaw.Auth.Ash.Strategy.Ldap.SignIn`). Through AshAuthentication (its plug, or `AshAuthentication.Strategy.action/4`) **it signs a user token as the password strategy does,** in the record's `:token` metadata, when the resource has tokens (unless the action's context sets `token_type` to anything but `:user`). **Every refusal is the same `AshAuthentication.Errors.AuthenticationFailed`,** so neither AshAuthentication's plug nor an API built on the action tells a wrong password from an unknown user; the reason and its explanation are in its `caused_by`, for logs;
- **`provision_with_<name>`:** a create accepting the identity, roles and source fields, and the display name's;
- **`refresh_with_<name>`:** an update accepting the roles and the display name's.

The strategy is registered for AshAuthentication's plug and router (`AshAuthentication.Strategy` protocol): **one phase, sign-in,** `POST /<subject>/<name>` (the user's subject name), the params under the subject's key (`username`, `password`), as the password strategy's sign-in is. It doesn't require tokens.

`Macaw.Auth.Ash` doesn't go through the action: it calls `sign_in/4` itself (§3) and makes its own session, so a directory sign-in through Macaw signs no extra token.

```test:ash-ldap-action
AshAuthentication.Strategy.action(nas, :sign_in, %{"username" => "bob", "password" => "bob-password"}) gives bob's record with a token that verifies; a wrong password is an error holding AuthenticationFailed; routes are [{"/user/nas", :sign_in}]
```

## 3. Signing in {#ash-ldap-sign-in}

`Macaw.Auth.Ash.Strategy.Ldap.sign_in/4` (`strategy`, `username`, `password`, `opts`) checks the password against the directory ([macaw_auth 07 §3](https://github.com/dcoai/macaw_auth/blob/main/spec/07-native-ldap.md#auth-ldap-flow)) and provisions the user (§4): `{:ok, record}`, or `{:error, reason, knows?}`:
- a directory refusal gives the source's reason, and **`knows?` is the source's own `knows?/2`** ([macaw_auth 07 §6](https://github.com/dcoai/macaw_auth/blob/main/spec/07-native-ldap.md#auth-ldap-knows)), so `Macaw.Auth.Ash`'s chain passes an unreachable directory, an unknown entry or a direct-bind wrong password on to the next strategy ([01 §2](01-backend.md#ash-authenticate));
- **a provisioning refusal is always final:** `:username_taken`, `:disabled` or `:provision_failed`;
- **a faulty source configuration** (§1) is `:misconfigured`, not final.

`Macaw.Auth.Ash.Strategy.Ldap.explain_refusal/1` explains a reason, for logs: `:username_taken` is `"a user with that username belongs to another source"`, `:disabled` is `"the user is disabled"`, `:misconfigured` is `"the strategy's directory configuration is faulty (source/1 names the fault)"`, `:provision_failed` is `"the directory accepted the user, but the user resource refused the row (logged)"`, and every other is the source's explanation.

```test:ash-ldap-reasons
sign_in/4 for alice with a wrong password is {:error, :invalid_credentials, false}; carol is {:error, :not_in_group, true}; an empty password is {:error, :empty_password, false}
```

```test:ash-ldap-refusals
through Macaw.Auth.authenticate, a wrong password, an unknown user, carol outside the required group and "alice,cn=users" are each :invalid_credentials, and no row for carol is made
```

```test:ash-ldap-tls
without the directory's CA, sign_in/4 is {:error, :tls_failed, false}
```

## 4. Provisioning {#ash-ldap-provision}

As `Macaw.Auth.Native.Provision` ([macaw_auth 06 §4](https://github.com/dcoai/macaw_auth/blob/main/spec/06-native-sources.md#auth-provision)), over the resource, by the identity field:
- **first sign-in:** the provision action makes a row with the directory's (normalized) username, its roles, `source_field` the directory's name, the display name when there is a field for it, and **no password;**
- **every later sign-in:** the refresh action replaces the row's roles and display name with the directory's, so a user removed from an admin group loses the role at their next sign-in;
- **a row with that username that another source owns** (a local user, or another directory's) **is never taken over:** `:username_taken`;
- **a disabled row stays refused,** `:disabled`, left as it is;
- **a source or disabled field the record lacks is `:provision_failed`,** logged naming the field, rather than reading as unset: a missing disabled field never lets a disabled user in;
- **two first sign-ins at once:** the resource needs **a unique identity on `identity_field`**, so the second create fails; it looks again, once, and uses the row the other made. Any other failure of the user resource (the create, the refresh, or the read by identity) is a fault in the resource: `:provision_failed`, logged with Ash's error, never raised.

**What the directory says beyond these is not stored:** its DN, the entry's id, the email, the group DNs (the native source's `extra`). A user resource has no standard place for them.

```test:ash-ldap-provision-first
alice's first sign-in through Macaw.Auth makes her row with source "nas", roles ["admin"] and display name "Alice Admin", and the user's id is the row's; bob signs in with ["viewer"]
```

```test:ash-ldap-refresh
roles refreshed to ["owner"] by hand are ["admin"] again at alice's next sign-in, on the same row
```

```test:ash-ldap-no-takeover
a local bob is never signed in by the directory's bob; a row "alice" owned by source "other" is refused, and keeps its source and roles
```

```test:ash-ldap-disabled
a disabled provisioned alice is :disabled with the right password and :invalid_credentials with a wrong one
```

```test:ash-ldap-absent-field
for alice's existing row and the right password, sign_in/4 with the nas strategy's disabled_field set to :locked_at, or its source_field to :owner, neither an attribute of the user resource, is {:error, :provision_failed, true}, with an error logged naming the field
```

```test:ash-ldap-provision-failed
a user resource whose provision action refuses the row (a required attribute the directory doesn't give) makes a first sign-in {:error, :provision_failed, true}, with Ash's error logged, and no row
```

```test:ash-ldap-session
a directory user's session resolves to them, with source "nas"
```
