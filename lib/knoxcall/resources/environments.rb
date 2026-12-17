module KnoxCall
  module Resources
    class Environments
      include UnwrapsEnvelope

      def initialize(client) = @client = client

      # Bare array — no pagination.
      def list = unwrap(@client.request("GET", "/v1/environments"))
      # A route can hold a configuration for a name that has no environment yet
      # (stored, serving nothing). Creating the name switches it on, so when such
      # a route carries a standing `decrypt` or `detokenize` field action and the
      # configuration sends somewhere the route does not already send, this
      # answers 403 unless the credential holds the action's own permission
      # (`transit:decrypt` / `vault:detokenize`). A token issued to a person is
      # always refused (`forbidden`); a narrowed OAuth token without the scope
      # gets `insufficient_scope`. Nothing is created; do not retry it unchanged.
      # See sdk/PARITY.md ("Creating or renaming onto an environment name").
      #
      # `is_default: true` makes the new environment the default, which clears the
      # current default's flag, so it needs `environment:update` as well as
      # `environment:create`; a key without it gets 403 `forbidden` and nothing is
      # created. `is_default` must be `true` or `false`: any other value (`"false"`,
      # `1`) is a 400 `validation_error`. See sdk/PARITY.md ("Making an environment
      # the default").
      def create(**input) = unwrap(@client.request("POST", "/v1/environments", body: input))
      # Renaming onto a name brings it into existence, exactly as #create does,
      # and can answer the same 403 (see #create). A change that keeps the name
      # never asks. `is_default` must be `true` or `false` (anything else is a 400
      # `validation_error`); omit it to leave the flag unchanged.
      def update(env_id, **input) = unwrap(@client.request("PATCH", "/v1/environments/#{encode(env_id)}", body: input))
      # Returns {"deleted" => true}.
      def delete(env_id) = unwrap(@client.request("DELETE", "/v1/environments/#{encode(env_id)}"))
    end
  end
end
