defmodule Macaw.Auth.Ash.PasswordChangeTest do
  @moduledoc """
  `Macaw.Auth.Ash.change_password/3` beyond the kit: each refusal, the
  proof, the owed change, and the session it keeps under
  `apply_on_password_change?` (the test user resource has it on).
  """

  use ExUnit.Case, async: false

  alias Macaw.Auth
  alias Macaw.Auth.Ash.PasswordChange
  alias Macaw.Auth.Ash.Test.{Fixtures, User}

  setup do
    :ok = Fixtures.reset!()
  end

  defp signs_in?(user, password),
    do: match?({:ok, _}, Auth.authenticate(%{username: user.username, password: password}))

  @tag verifies: "ash-change-password-kept"
  test "the change keeps the caller's session, revokes and announces the other, and swaps the password" do
    {user, %{password: old}} = Fixtures.user!(%{})
    {:ok, mine, here} = Auth.create_session(user)
    {:ok, theirs, there} = Auth.create_session(user)
    :ok = Auth.subscribe(user.id)

    assert Auth.change_password(user.id, "a new one", current: old, except: here.id) == :ok

    assert {:ok, _, %{id: id}} = Auth.fetch(mine)
    assert id == here.id
    assert Auth.fetch(theirs) == {:error, :invalid}
    assert_receive {:sessions_revoked, [gone]}
    assert gone == there.id
    refute_receive {:sessions_revoked, _}

    assert signs_in?(user, "a new one")
    refute signs_in?(user, old)
  end

  @tag verifies: "ash-change-password-refusals"
  test "every refusal changes nothing" do
    {user, %{password: old}} = Fixtures.user!(%{})
    {:ok, token, _} = Auth.create_session(user)

    directory_row =
      User
      |> Ash.Changeset.for_create(:seed, %{username: "dir-#{user.username}", source: "nas"},
        authorize?: false
      )
      |> Ash.create!()

    proof = [current: old]

    for {id, password, opts, refusal} <- [
          {user.id, "", proof, :no_password},
          {user.id, nil, proof, :no_password},
          {user.id, "nul\0byte", proof, :password_nul},
          {user.id, String.duplicate("x", 73), proof, :password_too_long},
          {Ecto.UUID.generate(), "fine", proof, :not_found},
          {"not-a-uuid", "fine", proof, :not_found},
          {directory_row.id, "fine", proof, :not_local},
          {user.id, "fine", [], :invalid_credentials},
          {user.id, "fine", [current: "not it"], :invalid_credentials},
          {user.id, "fine", [current: :owed], :invalid_credentials},
          {user.id, "fine", [current: 42], :invalid_credentials}
        ] do
      assert Auth.change_password(id, password, opts) == {:error, refusal},
             inspect({password, opts, refusal})
    end

    assert signs_in?(user, old)
    assert {:ok, _, _} = Auth.fetch(token)

    # The limit is the provider's: its max_bytes/0, bcrypt's 72, else none.
    assert PasswordChange.max_bytes(Macaw.Auth.Ash.Test.Hash) == 72
    assert PasswordChange.max_bytes(AshAuthentication.BcryptProvider) == 72
    assert PasswordChange.max_bytes(AshAuthentication.Argon2Provider) == :infinity

    # 72 bytes is what bcrypt reads, and is accepted.
    seventy_two = String.duplicate("y", 72)
    assert Auth.change_password(user.id, seventy_two, current: old) == :ok
    assert signs_in?(user, seventy_two)
  end

  @tag verifies: "ash-change-password-owed"
  test ":owed changes an owing user's password once, and clears what they owe" do
    {user, %{password: old}} = Fixtures.user!(%{must_change_password: true})
    {:ok, user} = Auth.authenticate(%{username: user.username, password: old})
    {:ok, token, session} = Auth.create_session(user)
    assert Auth.pending_step(user, session) == :password_change

    assert Auth.change_password(user.id, "chosen at last", current: :owed, except: session.id) ==
             :ok

    {:ok, user, session} = Auth.fetch(token)
    refute user.must_change_password
    assert Auth.pending_step(user, session) == nil

    assert Auth.change_password(user.id, "again", current: :owed) ==
             {:error, :invalid_credentials}
  end

  @tag verifies: "ash-change-password-spare"
  test "the revoke-all spares the kept session only for a password change's actor" do
    {user, _} = Fixtures.user!(%{})
    {:ok, strategy} = AshAuthentication.Info.strategy(User, :log_out_everywhere)
    record = Ash.get!(User, user.id, authorize?: false)

    for actor <- [nil, %{id: "someone"}, %PasswordChange{keep: nil}] do
      {:ok, kept, _} = Auth.create_session(user)

      :ok =
        AshAuthentication.Strategy.action(strategy, :log_out_everywhere, %{user: record},
          actor: actor,
          authorize?: false
        )

      assert Auth.fetch(kept) == {:error, :invalid}, inspect(actor)
    end

    {:ok, kept, session} = Auth.create_session(user)
    {:ok, other, _} = Auth.create_session(user)

    :ok =
      AshAuthentication.Strategy.action(strategy, :log_out_everywhere, %{user: record},
        actor: %PasswordChange{keep: session.id},
        authorize?: false
      )

    assert {:ok, _, _} = Auth.fetch(kept)
    assert Auth.fetch(other) == {:error, :invalid}
  end
end
