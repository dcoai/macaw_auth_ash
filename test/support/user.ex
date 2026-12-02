defmodule Macaw.Auth.Ash.Test.User do
  @moduledoc """
  The test app's user resource, as an Ash host declares one: a password
  strategy, the LDAP strategy (`nas`, used only when the backend's
  `strategies` name it), log-out-everywhere, a roles attribute, and the
  fields `Macaw.Auth.Ash` reads (display name, source, disabled).
  """

  use Ash.Resource,
    domain: Macaw.Auth.Ash.Test.Accounts,
    data_layer: AshSqlite.DataLayer,
    extensions: [AshAuthentication, Macaw.Auth.Ash.Strategy.Ldap],
    authorizers: [Ash.Policy.Authorizer]

  sqlite do
    table("users")
    repo(Macaw.Auth.Ash.Test.Repo)
  end

  authentication do
    tokens do
      enabled?(true)
      token_resource(Macaw.Auth.Ash.Test.Token)
      store_all_tokens?(true)
      require_token_presence_for_authentication?(true)
      token_lifetime({30, :days})
      signing_secret(fn _, _ -> {:ok, "macaw-auth-ash-test-signing-secret-of-some-length"} end)
    end

    strategies do
      password :password do
        identity_field(:username)
        hashed_password_field(:hashed_password)
        hash_provider(Macaw.Auth.Ash.Test.Hash)

        resettable do
          sender(Macaw.Auth.Ash.Test.ResetSender)
          password_reset_action_name(:reset_password_with_token)
          request_password_reset_action_name(:request_password_reset_token)
        end
      end

      ldap :nas do
        source({Macaw.Auth.Ash.Test.Directory, :nas, []})
        identity_field(:username)
        roles_field(:roles)
        source_field(:source)
        display_name_field(:display_name)
        disabled_field(:disabled_at)
      end
    end

    add_ons do
      log_out_everywhere do
        # As `mix ash_authentication.install` writes it (macaw_auth_ash#19).
        apply_on_password_change?(true)
      end
    end
  end

  attributes do
    uuid_primary_key(:id)
    attribute(:username, :string, allow_nil?: false, public?: true)
    attribute(:hashed_password, :string, sensitive?: true, public?: false)
    attribute(:display_name, :string, public?: true)
    attribute(:roles, {:array, :string}, default: [], allow_nil?: false, public?: true)
    attribute(:source, :string, default: "local", allow_nil?: false, public?: true)
    attribute(:disabled_at, :utc_datetime_usec, public?: true)
    attribute(:must_change_password, :boolean, default: false, allow_nil?: false, public?: true)
  end

  # No actor may read or write a user: Macaw.Auth.Ash makes every call with
  # authorize?: false (spec 01), so the suite passing under this policy shows it.
  # AshAuthentication's own interactions keep their bypass, as its docs advise.
  policies do
    bypass AshAuthentication.Checks.AshAuthenticationInteraction do
      authorize_if(always())
    end

    policy always() do
      forbid_if(always())
    end
  end

  identities do
    identity(:unique_username, [:username])
  end

  actions do
    # The primary update is what Macaw.Auth.Ash.change_password/3 writes a
    # new hash through (`password_change_action`'s default).
    defaults([:read, :destroy, update: [:display_name]])

    create :seed do
      accept([:username, :hashed_password, :display_name, :roles, :source, :must_change_password])
    end

    update :disable do
      change(set_attribute(:disabled_at, &DateTime.utc_now/0))
    end

    # The installer's two password changes, both non-atomic: the ones
    # EEF-CVE-2026-110826 left unrevoked before ash_authentication 4.15.1.
    update :change_password do
      require_atomic?(false)
      accept([])
      argument(:current_password, :string, sensitive?: true, allow_nil?: false)
      argument(:password, :string, sensitive?: true, allow_nil?: false)
      argument(:password_confirmation, :string, sensitive?: true, allow_nil?: false)

      validate(confirm(:password, :password_confirmation))

      validate(
        {AshAuthentication.Strategy.Password.PasswordValidation,
         strategy_name: :password, password_argument: :current_password}
      )

      change({AshAuthentication.Strategy.Password.HashPasswordChange, strategy_name: :password})
    end

    read :get_by_username do
      get_by(:username)
    end

    action :request_password_reset_token do
      argument(:username, :string, allow_nil?: false)

      run({AshAuthentication.Strategy.Password.RequestPasswordReset, action: :get_by_username})
    end

    update :reset_password_with_token do
      require_atomic?(false)
      argument(:reset_token, :string, allow_nil?: false, sensitive?: true)
      argument(:password, :string, allow_nil?: false, sensitive?: true)
      argument(:password_confirmation, :string, allow_nil?: false, sensitive?: true)

      validate(AshAuthentication.Strategy.Password.ResetTokenValidation)
      validate(AshAuthentication.Strategy.Password.PasswordConfirmationValidation)
      change(AshAuthentication.Strategy.Password.HashPasswordChange)
      change(AshAuthentication.GenerateTokenChange)
    end
  end
end
