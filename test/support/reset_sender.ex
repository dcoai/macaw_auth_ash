defmodule Macaw.Auth.Ash.Test.ResetSender do
  @moduledoc """
  The test user's password-reset sender: it hands the reset token to the
  process that asked for it, where a host would email a link
  (macaw_auth_ash#19).
  """

  use AshAuthentication.Sender

  @impl true
  def send(user, token, _opts) do
    Kernel.send(self(), {:reset_token, user.id, token})
    :ok
  end
end
