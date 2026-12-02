defmodule Macaw.Auth.Ash.Config do
  @moduledoc """
  `Macaw.Auth.Ash`'s configuration, read from the application environment
  and checked, so a fault names its key rather than failing a sign-in
  somewhere deeper:

      config :macaw_auth, Macaw.Auth.Ash,
        user_resource: MyApp.Accounts.User,
        token_resource: MyApp.Accounts.Token,   # default: the user resource's
        domain: MyApp.Accounts,                 # default: the user resource's
        strategies: [:password, :nas],          # or strategy: :password
        roles_from: :roles,                     # or {MyApp.Accounts, :roles_of}
        username_field: :email,                 # default: the first strategy's identity field
        display_name_field: :name,              # optional
        source_field: :source,                  # optional; without it every user is "local"
        disabled_field: :disabled_at,           # optional, boolean or timestamp
        must_change_password_field: :must_change_password,   # optional, boolean
        password_change_action: :update,        # default: the primary update action
        idle_days: 14

  - `strategies` are AshAuthentication strategy names on the user
    resource, tried in order as `Macaw.Auth.Native`'s sources are: the
    first that knows the user decides (`Macaw.Auth.Ash.authenticate/2`).
    Each is a password strategy or a `Macaw.Auth.Ash.Strategy.Ldap`.
  - `roles_from` is an attribute holding a list of strings, or `{m, f}`
    called with the user record.
  - `must_change_password_field`: a boolean attribute; a user whose
    value is `true` owes a password change (`Macaw.Auth.pending_step/2`),
    and `Macaw.Auth.Ash.change_password/3` sets it back to `false`.
    Without it no user owes one.
  - `password_change_action`: the user resource's update action
    `Macaw.Auth.Ash.change_password/3` writes a new hash through, so the
    host's own changes and notifiers run on it. It defaults to the
    resource's primary update action, and is required when a password
    strategy is configured and the resource has none.
  - `idle_days`: a session unused this long expires; 1 to 3650, as the
    native backend's `session_idle_days`. **The user resource's
    `token_lifetime` must be at least this long**: the JWT's expiry is a
    session's absolute limit (`Macaw.Auth.Ash.Sessions`), so a shorter
    lifetime would end sessions before they are idle. It is checked here,
    not left to a host to notice.

  Two of the resources' own faults are refused here too, though a compile
  warning names them first (Spark reports a verifier's error as a warning,
  so they compile unless warnings are errors): a token resource without
  `Macaw.Auth.Ash.Notifier`, and an LDAP strategy on the user resource,
  named in `strategies` or not, whose field option isn't an attribute.

  Read on every call (`get/0`), not cached: it is a handful of keyword
  lookups, and a test or a host that changes it sees the change at once.

  **Errors are values:** `get/0` and `parse/1` answer `{:ok, config}` or `{:error, message}`,
  the message naming the key, `"config :macaw_auth, Macaw.Auth.Ash: <fault>"`.
  `get!/0` and `parse!/1` are their twins, raising `ArgumentError` with
  that message, for a host's boot: the backend's `check_config!/0` calls
  `get!/0`, so a misconfigured host refuses to start, and the library's
  own readers call it after, on a configuration boot has checked.
  """

  alias Macaw.Auth.Ash.Strategy.Ldap

  @enforce_keys [:user_resource, :token_resource, :domain, :strategies, :primary_key]
  defstruct [
    :user_resource,
    :token_resource,
    :domain,
    :strategies,
    :primary_key,
    :username_field,
    :display_name_field,
    :source_field,
    :disabled_field,
    :must_change_password_field,
    :password_change_action,
    roles_from: :roles,
    idle_days: 14
  ]

  @type t :: %__MODULE__{
          user_resource: module(),
          token_resource: module(),
          domain: module(),
          strategies: [struct()],
          primary_key: atom(),
          username_field: atom(),
          display_name_field: atom() | nil,
          source_field: atom() | nil,
          disabled_field: atom() | nil,
          must_change_password_field: atom() | nil,
          password_change_action: atom() | nil,
          roles_from: atom() | {module(), atom()},
          idle_days: pos_integer()
        }

  @keys ~w(user_resource token_resource domain strategy strategies roles_from username_field
           display_name_field source_field disabled_field must_change_password_field
           password_change_action idle_days)a

  @prefix "config :macaw_auth, Macaw.Auth.Ash: "

  @doc """
  The configuration from the application environment, checked:
  `{:ok, config}`, or `{:error, message}` naming the fault.
  """
  @spec get() :: {:ok, t()} | {:error, String.t()}
  def get, do: parse(Application.get_env(:macaw_auth, Macaw.Auth.Ash, []))

  @doc "`get/0`'s configuration; raises `ArgumentError` with its message where it errs."
  @spec get!() :: t()
  def get! do
    case get() do
      {:ok, config} -> config
      {:error, message} -> raise ArgumentError, message
    end
  end

  @doc """
  Checks `settings`, a keyword list, as `get/0` does: `{:ok, config}`, or
  `{:error, message}` naming the first fault. Anything else for `settings`
  is a fault too, never a raise.
  """
  @spec parse(term()) :: {:ok, t()} | {:error, String.t()}
  def parse(settings) do
    case check(settings) do
      {:ok, config} -> {:ok, config}
      {:error, fault} -> {:error, @prefix <> fault}
    end
  end

  @doc "`parse/1`'s configuration; raises `ArgumentError` with its message where it errs."
  @spec parse!(term()) :: t()
  def parse!(settings) do
    case parse(settings) do
      {:ok, config} -> config
      {:error, message} -> raise ArgumentError, message
    end
  end

  # The faults in the order they were always found, the first one answered.
  defp check(settings) do
    with :ok <- keyword(settings),
         :ok <- known(settings),
         {:ok, user} <- required(settings, :user_resource),
         :ok <- resource(user, :user_resource),
         {:ok, token} <- token_resource(settings, user),
         :ok <- resource(token, :token_resource),
         :ok <- token_extension(token),
         :ok <- notifier(token),
         {:ok, domain} <- domain(settings, user),
         :ok <- ldap_fields(user),
         {:ok, strategies} <- strategies(user, settings),
         {:ok, idle_days} <- idle_days(Keyword.get(settings, :idle_days, 14)),
         :ok <- token_lifetime(user, idle_days),
         {:ok, primary_key} <- primary_key(user),
         {:ok, username_field} <-
           attribute(
             user,
             :username_field,
             Keyword.get(settings, :username_field, hd(strategies).identity_field)
           ),
         {:ok, display_name_field} <- optional_attribute(user, settings, :display_name_field),
         {:ok, source_field} <- optional_attribute(user, settings, :source_field),
         {:ok, disabled_field} <- optional_attribute(user, settings, :disabled_field),
         {:ok, must_change_password_field} <-
           optional_attribute(user, settings, :must_change_password_field),
         {:ok, password_change_action} <- password_change_action(user, settings, strategies),
         {:ok, roles_from} <- roles_from(user, Keyword.get(settings, :roles_from, :roles)) do
      {:ok,
       %__MODULE__{
         user_resource: user,
         token_resource: token,
         domain: domain,
         strategies: strategies,
         primary_key: primary_key,
         username_field: username_field,
         display_name_field: display_name_field,
         source_field: source_field,
         disabled_field: disabled_field,
         must_change_password_field: must_change_password_field,
         password_change_action: password_change_action,
         roles_from: roles_from,
         idle_days: idle_days
       }}
    end
  end

  defp keyword(settings) do
    if is_list(settings) and Keyword.keyword?(settings),
      do: :ok,
      else: {:error, "the settings are not a keyword list"}
  end

  defp known(settings) do
    case Keyword.keys(settings) -- @keys do
      [] -> :ok
      unknown -> {:error, "unknown keys #{inspect(unknown)}"}
    end
  end

  defp required(settings, key) do
    case Keyword.get(settings, key) do
      nil -> {:error, "#{key} is required"}
      value -> {:ok, value}
    end
  end

  defp resource(module, key) do
    if is_atom(module) and Ash.Resource.Info.resource?(module),
      do: :ok,
      else: {:error, "#{key}: #{inspect(module)} is not an Ash resource"}
  end

  defp token_resource(settings, user) do
    case Keyword.fetch(settings, :token_resource) do
      {:ok, token} ->
        {:ok, token}

      :error ->
        case authentication?(user) &&
               AshAuthentication.Info.authentication_tokens_token_resource(user) do
          {:ok, token} -> {:ok, token}
          _ -> {:error, "token_resource is required (#{inspect(user)} names none)"}
        end
    end
  end

  # The domain every call names: one that isn't an Ash domain would make the
  # first sign-in raise inside Ash, so it is refused here.
  defp domain(settings, user) do
    case Keyword.get_lazy(settings, :domain, fn -> Ash.Resource.Info.domain(user) end) do
      nil ->
        {:error, "domain is required (#{inspect(user)} names none)"}

      domain ->
        if is_atom(domain) and Spark.Dsl.is?(domain, Ash.Domain),
          do: {:ok, domain},
          else: {:error, "domain: #{inspect(domain)} is not an Ash domain"}
    end
  end

  # A resource without AshAuthentication has none of its options to read.
  defp authentication?(resource),
    do: AshAuthentication in Spark.extensions(resource)

  defp token_extension(token) do
    if Spark.Dsl.Extension.get_persisted(token, :macaw_auth_ash_token?, false),
      do: :ok,
      else:
        {:error,
         "token_resource #{inspect(token)} needs the Macaw.Auth.Ash.TokenResource extension"}
  end

  # The extension's verifier only warns (Spark reports a verifier's error
  # as a compile warning), so it is refused here whatever the build flags.
  defp notifier(token) do
    if Macaw.Auth.Ash.Notifier in Ash.Resource.Info.notifiers(token),
      do: :ok,
      else:
        {:error,
         "token_resource #{inspect(token)} needs Macaw.Auth.Ash.Notifier among its notifiers"}
  end

  defp strategies(user, settings) do
    names =
      case {Keyword.get(settings, :strategies), Keyword.get(settings, :strategy)} do
        {nil, nil} -> {:ok, [:password]}
        {nil, name} -> {:ok, [name]}
        {names, nil} when is_list(names) and names != [] -> {:ok, names}
        _ -> {:error, "set one of strategy (a name) or strategies (a non-empty list)"}
      end

    with {:ok, names} <- names, do: all(names, &strategy(user, &1))
  end

  defp strategy(user, name) do
    case is_atom(name) and authentication?(user) and AshAuthentication.Info.strategy(user, name) do
      {:ok, %AshAuthentication.Strategy.Password{} = s} -> {:ok, s}
      {:ok, %Ldap{} = s} -> {:ok, s}
      {:ok, other} -> {:error, "strategy #{inspect(name)} is a #{inspect(other.__struct__)}"}
      _ -> {:error, "strategy #{inspect(name)} is not on #{inspect(user)}"}
    end
  end

  # `{:ok, [value]}` when `fun` answers `{:ok, value}` for each, else its first error.
  defp all(items, fun) do
    items
    |> Enum.reduce_while({:ok, []}, fn item, {:ok, acc} ->
      case fun.(item) do
        {:ok, value} -> {:cont, {:ok, [value | acc]}}
        {:error, _} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, values} -> {:ok, Enum.reverse(values)}
      error -> error
    end
  end

  # Every LDAP strategy on the user resource, named in `strategies` or not
  # (AshAuthentication's plug signs in through it either way): each field
  # option an attribute. The strategy's verifier only warns, and a disabled
  # field that isn't one would let a disabled user in.
  defp ldap_fields(user) do
    fields =
      for %Ldap{} = strategy <- strategies_on(user),
          {key, name} <- Ldap.fields(strategy),
          do: {"strategy #{inspect(strategy.name)}'s #{key}", name}

    with {:ok, _} <- all(fields, fn {key, name} -> attribute(user, key, name) end), do: :ok
  end

  defp strategies_on(user) do
    if authentication?(user),
      do: AshAuthentication.Info.authentication_strategies(user),
      else: []
  end

  # Sessions name their user by the subject's one primary key value.
  defp primary_key(user) do
    case Ash.Resource.Info.primary_key(user) do
      [key] ->
        {:ok, key}

      keys ->
        {:error, "user_resource needs a single-attribute primary key, not #{inspect(keys)}"}
    end
  end

  defp optional_attribute(user, settings, key) do
    case Keyword.get(settings, key) do
      nil -> {:ok, nil}
      name -> attribute(user, key, name)
    end
  end

  defp attribute(user, key, name) do
    if is_atom(name) and Ash.Resource.Info.attribute(user, name),
      do: {:ok, name},
      else: {:error, "#{key}: #{inspect(name)} is not an attribute of #{inspect(user)}"}
  end

  # The update action a password change writes its hash through: the one named, else the
  # primary update action. Only a host signing in by password needs one, and one that
  # does is refused at boot without it, never at a user's first change.
  defp password_change_action(user, settings, strategies) do
    password? = Enum.any?(strategies, &match?(%AshAuthentication.Strategy.Password{}, &1))

    case Keyword.get(settings, :password_change_action) do
      nil ->
        case {Ash.Resource.Info.primary_action(user, :update), password?} do
          {%{name: name}, _} ->
            {:ok, name}

          {nil, false} ->
            {:ok, nil}

          {nil, true} ->
            {:error,
             "password_change_action is required (#{inspect(user)} has no primary update " <>
               "action for a password change to write through)"}
        end

      name ->
        case is_atom(name) and Ash.Resource.Info.action(user, name) do
          %{type: :update} ->
            {:ok, name}

          _ ->
            {:error,
             "password_change_action: #{inspect(name)} is not an update action of #{inspect(user)}"}
        end
    end
  end

  defp roles_from(user, name) when is_atom(name), do: attribute(user, :roles_from, name)

  defp roles_from(_user, {m, f} = mf) when is_atom(m) and is_atom(f) do
    Code.ensure_loaded(m)

    if function_exported?(m, f, 1),
      do: {:ok, mf},
      else: {:error, "roles_from: #{inspect(m)}.#{f}/1 is not defined"}
  end

  defp roles_from(_user, other),
    do: {:error, "roles_from: #{inspect(other)} is neither an attribute nor {module, function}"}

  defp idle_days(days) when is_integer(days) and days in 1..3650, do: {:ok, days}

  defp idle_days(other),
    do: {:error, "idle_days: #{inspect(other)} is not an integer from 1 to 3650"}

  # The user JWT's lifetime (AshAuthentication's transformer has made it
  # `{amount, unit}`), against the idle period it must outlast.
  defp token_lifetime(user, idle_days) do
    case authentication?(user) &&
           AshAuthentication.Info.authentication_tokens_token_lifetime(user) do
      {:ok, lifetime} ->
        if seconds(lifetime) < idle_days * 86_400,
          do:
            {:error,
             "idle_days: #{idle_days} is longer than #{inspect(user)}'s token_lifetime " <>
               "#{inspect(lifetime)}: sessions would end at the token's expiry before they " <>
               "are idle; set token_lifetime to at least #{idle_days} days" <>
               shorter(div(seconds(lifetime), 86_400))},
          else: :ok

      _ ->
        {:error, "user_resource: #{inspect(user)} has no token_lifetime"}
    end
  end

  defp shorter(0), do: ""
  defp shorter(days), do: ", or idle_days to at most #{days}"

  defp seconds({n, :days}), do: n * 86_400
  defp seconds({n, :hours}), do: n * 3_600
  defp seconds({n, :minutes}), do: n * 60
  defp seconds({n, :seconds}), do: n
end
