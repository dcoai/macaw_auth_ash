defmodule Macaw.Auth.Ash.UntrustedInputTest do
  @moduledoc """
  The readers of untrusted input answer values (#12, #34, spec/00 §5): over
  generated malformed input, each answers `{:ok, _}` or `{:error, ...}` and
  never raises. Sign-in credentials and the client's address are what a
  viewer controls. A configuration, an LDAP source's map and a source
  function's answer are what a host's settings hold. A username and a
  password are what a directory's DN and bind are built from.

  The directory sign-in runs against the OpenLDAP fixture when
  MACAW_AUTH_LDAP_HOST names it (CI's `ldap` service), and against nothing
  listening otherwise, where every attempt is `:connect_failed`. Either way
  it answers a value.
  """

  use ExUnit.Case, async: false
  use ExUnitProperties

  import ExUnit.CaptureLog

  alias Macaw.Auth.Ash.Config
  alias Macaw.Auth.Ash.Strategy.Ldap
  alias Macaw.Auth.Ash.Test.{Directory, Fixtures, Token, User}

  setup do
    :ok = Fixtures.reset!()
    {:ok, nas} = AshAuthentication.Info.strategy(User, :nas)
    %{nas: nas}
  end

  # Any term a request or a setting could carry: text (invalid UTF-8 included),
  # numbers, atoms, and their nesting.
  defp junk do
    leaf =
      one_of([
        constant(nil),
        boolean(),
        integer(),
        float(),
        binary(),
        string(:printable),
        member_of(["", " ", "admin", "\0", <<255, 254>>, "*)(uid=*", "uid=x,dc=y", "alice"]),
        member_of([:password, :nas, :roles, :username, :ldap, User, Token, String])
      ])

    tree(leaf, fn child ->
      one_of([
        list_of(child, max_length: 3),
        map_of(child, child, max_length: 3),
        tuple({child, child})
      ])
    end)
  end

  @config_keys ~w(user_resource token_resource domain strategy strategies roles_from
                  username_field display_name_field source_field disabled_field idle_days)a

  @ldap_keys ~w(host port ssl starttls allow_plaintext cacertfile user_dn_template bind_dn
                bind_password user_base user_filter username_attr groups required_group
                role_mapping default_role name timeout)a

  # A setting's key with a junk value, or the value a good setting holds.
  defp entry(keys, good) do
    gen all(
          key <- member_of(keys),
          value <- one_of([junk(), constant(Map.get(good, key))])
        ) do
      {key, value}
    end
  end

  defp answered?({:ok, _}), do: true
  defp answered?({:error, _}), do: true
  defp answered?({:error, reason, knows?}) when is_atom(reason) and is_boolean(knows?), do: true
  defp answered?(_other), do: false

  @tag verifies: "ash-untrusted-config"
  property "Config.parse/1 answers a value for any settings, never a raise" do
    good = %{user_resource: User, token_resource: Token, strategies: [:password, :nas]}

    check all(
            settings <-
              one_of([
                junk(),
                list_of(entry(@config_keys, good), max_length: 5),
                map(list_of(entry(@config_keys, good), max_length: 5), &Map.new/1),
                map(
                  list_of(entry(@config_keys, good), max_length: 4),
                  &[{:user_resource, User} | &1]
                )
              ]),
            max_runs: 200
          ) do
      result = Config.parse(settings)
      assert answered?(result), "Config.parse(#{inspect(settings)}) answered #{inspect(result)}"
    end
  end

  @tag verifies: "ash-untrusted-source"
  property "Strategy.Ldap.source/1 answers a value for any source, never a raise", %{nas: nas} do
    good = Directory.nas()

    check all(
            source <-
              one_of([
                map(list_of(entry(@ldap_keys, good), max_length: 6), &Map.new/1),
                map(
                  list_of(entry(@ldap_keys, good), max_length: 6),
                  &Map.merge(good, Map.new(&1))
                ),
                map(junk(), &{Function, :identity, [&1]})
              ]),
            max_runs: 200
          ) do
      result = Ldap.source(%{nas | source: source})
      assert answered?(result), "source #{inspect(source)} answered #{inspect(result)}"
    end
  end

  @tag verifies: "ash-untrusted-sign-in"
  property "a sign-in answers a refusal for any credentials and address, never a raise" do
    check all(
            credentials <-
              one_of([
                junk(),
                fixed_map(%{username: junk(), password: junk()}),
                fixed_map(%{username: string(:printable), password: binary()})
              ]),
            address <- junk(),
            max_runs: 40
          ) do
      capture_log(fn ->
        result = Macaw.Auth.Ash.authenticate(credentials, remote_ip: address)

        assert match?({:error, _}, result),
               "authenticate(#{inspect(credentials)}, remote_ip: #{inspect(address)}) answered #{inspect(result)}"
      end)
    end
  end

  @tag verifies: "ash-untrusted-sign-in"
  property "the directory sign-in answers a value for any username and password", %{nas: nas} do
    check all(
            username <- one_of([string(:printable), binary(), constant("alice,cn=users")]),
            password <- one_of([string(:printable), binary()]),
            max_runs: 30
          ) do
      capture_log(fn ->
        result = Ldap.sign_in(nas, username, password, [])
        assert answered?(result), "sign_in(#{inspect(username)}) answered #{inspect(result)}"
      end)
    end
  end
end
