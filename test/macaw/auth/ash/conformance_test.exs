defmodule Macaw.Auth.Ash.ConformanceTest do
  # The kit, run against the Ash backend over the test app. Two groups are
  # pending, not passed by a stub: AshAuthentication 4.x has no TOTP
  # strategy, and this backend has no sign-in throttle (macaw_auth_ash#39).
  use Macaw.Auth.Conformance,
    backend: Macaw.Auth.Ash,
    fixtures: Macaw.Auth.Ash.Test.Fixtures,
    pending: [
      second_factor: "AshAuthentication 4.x has no TOTP strategy; supported when 5.0 is final",
      throttle: "no sign-in throttle of this backend's own yet (macaw_auth_ash#39)"
    ]

  @pending %{
    "conformance: second factor" =>
      "pending (second factor): AshAuthentication 4.x has no TOTP strategy; " <>
        "supported when 5.0 is final",
    "conformance: throttle" =>
      "pending (throttle): no sign-in throttle of this backend's own yet (macaw_auth_ash#39)"
  }

  # The kit's tests are defined inside macaw_auth (`use` above), where no
  # source scan of this repository sees them; this test reads the ones this
  # module registered, so the run the spec describes is checked here. Each
  # of the twenty passes or fails this same suite.
  @tag verifies: "ash-kit"
  test "the kit runs its twenty tests here and holds its nine second-factor tests and its throttle test pending" do
    kit =
      for test <- __MODULE__.__ex_unit__().tests,
          String.starts_with?(to_string(test.tags.describe), "conformance: "),
          do: test

    {pending, run} = Enum.split_with(kit, & &1.tags[:skip])
    assert length(run) == 20

    assert Enum.frequencies_by(pending, & &1.tags.describe) ==
             %{"conformance: second factor" => 9, "conformance: throttle" => 1}

    for test <- pending, do: assert(test.tags.skip == @pending[test.tags.describe])
  end
end
