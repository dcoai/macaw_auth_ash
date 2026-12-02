defmodule Macaw.Auth.Ash.PasswordChange do
  @moduledoc """
  A user's own password change, `Macaw.Auth.Ash.change_password/3`.

  **No session alone changes a password.** `:current` is the proof: the
  user's current password, checked by the password strategy's hash
  provider as a sign-in checks one, or `:owed`, for a user whose
  `must_change_password_field` is set. A change with neither, or with a
  wrong one, changes nothing: `{:error, :invalid_credentials}`.

  The new password is refused, before anything is checked or written,
  when it is empty or not a string (`:no_password`), holds a NUL byte
  (`:password_nul`), or is longer than the hash provider reads
  (`:password_too_long`). The limit is the provider's own `max_bytes/0`
  where it exports one, as macaw_auth's hashers do; it is 72 bytes for
  AshAuthentication's bcrypt provider, and none otherwise. A user the
  resource doesn't have is `:not_found`. One with no password hash (a
  directory user) is `:not_local`, and so is every user when no password
  strategy is configured.

  The hash is written through the user resource's own update action
  (`password_change_action`), so the host's changes and notifiers run, and
  `must_change_password_field` is cleared with it. Every other session of
  the user's is then revoked and announced (unless `announce: false`), and
  the one `:except` names is kept.

  **This struct is the write's actor.** With `apply_on_password_change?`,
  AshAuthentication revokes the user's stored tokens inside the write,
  through the token resource's `revoke_all_stored_for_subject` and with the
  write's actor. `Macaw.Auth.Ash.SpareSession`, which
  `Macaw.Auth.Ash.TokenResource` adds to that action, reads `keep` from it
  and leaves that session out. The actor authorizes nothing: every call
  here is made with `authorize?: false`, as all of this library's are.
  """

  alias AshAuthentication.Strategy.Password
  alias Macaw.Auth.Ash.{Config, Sessions}

  @enforce_keys [:keep]
  defstruct [:keep]

  @typedoc "The actor of a password change's write: the session id it keeps, or nil."
  @type t :: %__MODULE__{keep: String.t() | nil}

  @bcrypt_max_bytes 72

  @doc """
  Changes `user_id`'s password to `password`: `:ok`, or `{:error, reason}`
  as the moduledoc lists them. Options: `:current` (the proof), `:except`
  (the session kept), `:announce` (default true).
  """
  @spec change(term(), term(), keyword()) :: :ok | {:error, atom()}
  def change(user_id, password, opts) do
    config = Config.get!()
    keep = Keyword.get(opts, :except)

    with {:ok, strategy} <- strategy(config),
         :ok <- acceptable(password, strategy.hash_provider),
         {:ok, record} <- record(config, user_id),
         {:ok, hash} <- local_hash(record, strategy),
         :ok <- proof(Keyword.get(opts, :current), record, hash, strategy, config),
         {:ok, new_hash} <- strategy.hash_provider.hash(password),
         {:ok, _record} <- write(config, strategy, record, new_hash, keep) do
      {_user_id, ids} = Sessions.revoke({:user, user_id}, except: keep)

      if ids != [] and Keyword.get(opts, :announce, true),
        do: Macaw.Auth.announce_revoked(user_id, ids)

      :ok
    end
  end

  # The first password strategy: the one whose hashes this backend holds.
  defp strategy(config) do
    case Enum.find(config.strategies, &match?(%Password{}, &1)) do
      nil -> {:error, :not_local}
      strategy -> {:ok, strategy}
    end
  end

  defp acceptable(password, provider) when is_binary(password) and password != "" do
    cond do
      String.contains?(password, <<0>>) -> {:error, :password_nul}
      byte_size(password) > max_bytes(provider) -> {:error, :password_too_long}
      true -> :ok
    end
  end

  defp acceptable(_password, _provider), do: {:error, :no_password}

  @doc """
  The longest password, in bytes, a hash provider reads: its own
  `max_bytes/0` where it exports one, 72 for AshAuthentication's bcrypt
  provider, else `:infinity`.
  """
  @spec max_bytes(module()) :: pos_integer() | :infinity
  def max_bytes(AshAuthentication.BcryptProvider), do: @bcrypt_max_bytes

  def max_bytes(provider) do
    Code.ensure_loaded(provider)
    if function_exported?(provider, :max_bytes, 0), do: provider.max_bytes(), else: :infinity
  end

  # An id that can't be the primary key's is no user, as an unknown one isn't.
  defp record(config, user_id) do
    case Ash.get(config.user_resource, user_id, ash(config) ++ [not_found_error?: false]) do
      {:ok, %{} = record} -> {:ok, record}
      _nil_or_error -> {:error, :not_found}
    end
  end

  defp local_hash(record, strategy) do
    case Map.get(record, strategy.hashed_password_field) do
      hash when is_binary(hash) and hash != "" -> {:ok, hash}
      _none -> {:error, :not_local}
    end
  end

  defp proof(:owed, record, _hash, _strategy, config) do
    if owes?(record, config), do: :ok, else: {:error, :invalid_credentials}
  end

  defp proof(current, _record, hash, strategy, _config) when is_binary(current) do
    if strategy.hash_provider.valid?(current, hash), do: :ok, else: {:error, :invalid_credentials}
  end

  defp proof(_none, _record, _hash, _strategy, _config), do: {:error, :invalid_credentials}

  @doc "Whether `record` owes a password change: its `must_change_password_field` is `true`."
  @spec owes?(struct(), Config.t()) :: boolean()
  def owes?(_record, %Config{must_change_password_field: nil}), do: false

  def owes?(record, %Config{must_change_password_field: field}),
    do: Map.get(record, field) == true

  defp write(config, strategy, record, hash, keep) do
    opts = ash(config) ++ [actor: %__MODULE__{keep: keep}]

    record
    |> Ash.Changeset.for_update(config.password_change_action, %{}, opts)
    |> Ash.Changeset.force_change_attribute(strategy.hashed_password_field, hash)
    |> clear_owed(config)
    |> Ash.update(opts)
    |> case do
      {:ok, record} -> {:ok, record}
      {:error, _error} -> {:error, :invalid}
    end
  end

  defp clear_owed(changeset, %Config{must_change_password_field: nil}), do: changeset

  defp clear_owed(changeset, %Config{must_change_password_field: field}),
    do: Ash.Changeset.force_change_attribute(changeset, field, false)

  defp ash(config), do: [domain: config.domain, authorize?: false]
end
