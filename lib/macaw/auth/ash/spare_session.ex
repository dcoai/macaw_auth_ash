defmodule Macaw.Auth.Ash.SpareSession do
  @moduledoc """
  Keeps the session a password change keeps: `Macaw.Auth.Ash.TokenResource`
  puts it on AshAuthentication's `revoke_all_stored_for_subject`.

  With `apply_on_password_change?`, AshAuthentication revokes every stored
  token of a user whose password hash changes, through that action, the
  session making the change included. The contract keeps that one
  (`c:Macaw.Auth.Backend.change_password/3`'s `:except`).
  `Macaw.Auth.Ash.change_password/3` writes the hash with a
  `%Macaw.Auth.Ash.PasswordChange{}` as the actor. AshAuthentication runs
  the revocation with the same actor, because it hands the update's
  context on. This change then leaves out the row whose `jti` it names.
  Every other revocation, with any other actor or none, is left as it is.
  """

  use Ash.Resource.Change

  require Ash.Expr

  alias Macaw.Auth.Ash.PasswordChange

  @impl true
  def change(changeset, _opts, context), do: spare(changeset, context)

  @impl true
  def atomic(changeset, _opts, context), do: {:ok, spare(changeset, context)}

  defp spare(changeset, %{actor: %PasswordChange{keep: keep}}) when is_binary(keep),
    do: Ash.Changeset.filter(changeset, Ash.Expr.expr(jti != ^keep))

  defp spare(changeset, _context), do: changeset
end
