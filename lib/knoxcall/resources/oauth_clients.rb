module KnoxCall
  module Resources
    # OAuth client registry. These endpoints bypass the standard success()
    # wrapper server-side: `data` has no accompanying meta, the list is NOT
    # paginated, and create/rotate_secret carry a top-level `warning` string —
    # surfaced here as an optional "warning" key on the returned Hash.
    class OAuthClients
      include UnwrapsEnvelope

      def initialize(client) = @client = client

      # Bare array — no pagination.
      def list = unwrap(@client.request("GET", "/v1/oauth-clients"))
      def get(id) = unwrap(@client.request("GET", "/v1/oauth-clients/#{encode(id)}"))
      # The response's "client_secret" (nil for public clients) is shown
      # exactly once — store it now. A server-side warning, when present, is
      # attached as the "warning" key. redirect_uris: at most 20 entries, each
      # a string of at most 2048 characters; the server refuses more with a 400
      # naming the entry by index (row 3-1767). The same holds on update.
      # grant_types: omit it for the server's default, ["client_credentials"];
      # it is sent as given, so an empty list is refused with a 400
      # (sdk/PARITY.md, row 3-2295).
      def create(**input) = unwrap_with_warning(@client.request("POST", "/v1/oauth-clients", body: input))
      # Returns {"id" => String}. Input is sent verbatim; the registered-key
      # policy fields (sdk/PARITY.md §22) are require_registered_key,
      # max_registered_keys, access_token_ttl_seconds, max_outstanding_tokens
      # and mint_rate_per_minute — an explicit nil on the last three CLEARS the
      # bound. require_registered_key: false needs the privileged
      # oauth_client:registered_key_disable action.
      #
      # active: false disables the client and revokes every token it has
      # issued. On a REVOKED client (delete), any active value is refused with
      # a 409 ConflictError of type "oauth_client_revoked" and nothing in the
      # request is written: revocation is permanent. A request without active,
      # such as a rename, still succeeds on a revoked client.
      def update(id, **input) = unwrap(@client.request("PATCH", "/v1/oauth-clients/#{encode(id)}", body: input))
      # The new "client_secret" is shown exactly once. The server's warning
      # is attached as the "warning" key.
      #
      # Rotation is containment: every access and refresh token the OLD secret
      # minted is revoked in the same transaction as the re-key, so they stop
      # working immediately rather than at their TTL. A rotation whose
      # revocation cannot complete is refused and the old secret keeps working —
      # you never hold a new secret for a client whose old tokens are still live.
      def rotate_secret(id) = unwrap_with_warning(@client.request("POST", "/v1/oauth-clients/#{encode(id)}/rotate-secret", body: {}))
      # Returns {"revoked" => true}.
      def revoke(id) = unwrap(@client.request("DELETE", "/v1/oauth-clients/#{encode(id)}"))
    end
  end
end
