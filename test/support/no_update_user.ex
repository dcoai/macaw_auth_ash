defmodule Macaw.Auth.Ash.Test.NoUpdateUser do
  @moduledoc """
  A user resource with no update action: under its password strategy,
  `Macaw.Auth.Ash.Config` refuses it unless `password_change_action` names
  one (there is none to name), and under its LDAP strategy alone it is
  accepted, with no password change to write. Only its DSL is read: no
  rows (ETS), in a domain of its own.
  """

  use Ash.Resource,
    domain: Macaw.Auth.Ash.Test.Elsewhere,
    data_layer: Ash.DataLayer.Ets,
    extensions: [AshAuthentication, Macaw.Auth.Ash.Strategy.Ldap]

  authentication do
    tokens do
      enabled?(true)
      token_resource(Macaw.Auth.Ash.Test.Token)
      require_token_presence_for_authentication?(true)
      token_lifetime({30, :days})
      signing_secret(fn _, _ -> {:ok, "macaw-auth-ash-test-signing-secret-of-some-length"} end)
    end

    strategies do
      password :password do
        identity_field(:username)
        hashed_password_field(:hashed_password)
        registration_enabled?(false)
      end

      ldap :nas do
        source({Macaw.Auth.Ash.Test.Directory, :nas, []})
        identity_field(:username)
        roles_field(:roles)
        source_field(:source)
      end
    end
  end

  attributes do
    uuid_primary_key(:id)
    attribute(:username, :string, allow_nil?: false, public?: true)
    attribute(:hashed_password, :string, sensitive?: true)
    attribute(:roles, {:array, :string}, default: [], public?: true)
    attribute(:source, :string, public?: true)
  end

  identities do
    identity(:unique_username, [:username], pre_check_with: Macaw.Auth.Ash.Test.Elsewhere)
  end

  actions do
    defaults([:read])
  end
end
