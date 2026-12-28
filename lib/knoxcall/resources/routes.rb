module KnoxCall
  module Resources
    class Routes
      include UnwrapsEnvelope

      def initialize(client) = @client = client

      # Paginated. Params: page (default 1), per_page (default 20, max 100),
      # plus endpoint filters. Returns the envelope:
      # {"data" => [...], "meta" => {"total", "page", "per_page", "total_pages", "request_id"}}.
      def list(**params) = @client.request("GET", "/v1/routes", query: params.empty? ? nil : params)

      # Yield every route, walking pages transparently. Returns a lazy
      # Enumerator when no block is given.
      def each(**params, &block)
        enum = paginate(params) { |p| list(**p) }
        block ? enum.each(&block) : enum
      end

      def get(route_id) = unwrap(@client.request("GET", "/v1/routes/#{encode(route_id)}"))
      def create(**input) = unwrap(@client.request("POST", "/v1/routes", body: input))
      # A route that carries a standing `decrypt` or `detokenize` field action is
      # destination-locked: storing a destination URL it does not already store
      # (`target_base_url`, or a `method_configs[].target_url`), or switching on
      # one it stores but does not send to (a disabled environment, an idle
      # method target), or sending it through an `egress_server_id` /
      # `data_plane_node_id` it does not already send through, answers 403 unless
      # the credential holds the action's own permission (`transit:decrypt` /
      # `vault:detokenize`). A token issued to a person is always refused
      # (`forbidden`); a narrowed OAuth token without the scope gets
      # `insufficient_scope`. Nothing is written; do not retry it unchanged.
      # A body that sets `data_plane_node_id` can also answer 409
      # `data_plane_node_changed`: that VPN connection was re-pointed while the
      # request was being checked, and nothing was written; re-read it and retry.
      # See sdk/PARITY.md ("Moving a route that decrypts or detokenizes").
      # A credential-shaped literal in `inject_headers_json` / `inject_body_json`
      # (or a `method_configs` copy of either), or any literal under a header
      # whose name always carries a credential, answers 400 `inline_credential`,
      # and nothing is written. See #upsert_environment and sdk/PARITY.md §11.
      #
      # A destination read back as "" is WITHHELD (it carries a credential that
      # cannot be removed without changing where requests go). Sending the read
      # back must not clear it: `target_base_url` nil, "" or blank, or a
      # `method_configs` entry for a withheld method with `target_url` empty or
      # absent, answers 400 `validation_error` and nothing is written
      # (sdk/PARITY.md, row 3-853 fold 2).
      #
      # A destination (`target_base_url`, a `method_configs` `target_url`) may
      # reference a Secret in a query parameter value, `?key={{secret:NAME}}` or
      # `{{secret_id:<uuid>}}`: the route proxy substitutes it when it sends the
      # request and logs only the reference, and that parameter is always sent
      # after the caller's own query. Credential material in a destination's path
      # or query, or a reference anywhere else, answers 400 `inline_credential`.
      # See sdk/PARITY.md ("A route's destination references a Secret").
      # `signature_tolerance_sec` and the `rate_limit_requests` /
      # `rate_limit_window_sec` / `rate_limit_burst` counts are 32-bit: at most
      # 2147483647. A value the server cannot store as one answers 400
      # `validation_error` and nothing is written, not even the name or slug; do
      # not retry it unchanged. See sdk/PARITY.md ("The four integer caller
      # controls are 32-bit").
      def update(route_id, **input) = unwrap(@client.request("PATCH", "/v1/routes/#{encode(route_id)}", body: input))
      # Returns {"deleted" => true}.
      def delete(route_id) = unwrap(@client.request("DELETE", "/v1/routes/#{encode(route_id)}"))

      # Paginated request logs. Params: page, per_page, plus filters.
      def get_logs(route_id, **params) = @client.request("GET", "/v1/routes/#{encode(route_id)}/logs", query: params.empty? ? nil : params)

      # Yield every log row, walking pages transparently. Returns a lazy
      # Enumerator when no block is given.
      def each_log(route_id, **params, &block)
        enum = paginate(params) { |p| get_logs(route_id, **p) }
        block ? enum.each(&block) : enum
      end

      # Bare array — no pagination.
      def list_environments(route_id) = unwrap(@client.request("GET", "/v1/routes/#{encode(route_id)}/environments"))
      # A route that carries a standing `decrypt` or `detokenize` field action is
      # destination-locked: storing a destination URL it does not already store
      # (`target_base_url`, or a `method_configs[].target_url`), or switching on
      # one it stores but does not send to (a disabled environment, an idle
      # method target), answers 403 unless
      # the credential holds the action's own permission (`transit:decrypt` /
      # `vault:detokenize`). A token issued to a person is always refused
      # (`forbidden`); a narrowed OAuth token without the scope gets
      # `insufficient_scope`. Nothing is written; do not retry it unchanged.
      # See sdk/PARITY.md ("Moving a route that decrypts or detokenizes").
      #
      # A credential-shaped literal in `inject_headers_json` / `inject_body_json`
      # (`Bearer sk_live_...`, a vendor token, PEM private key material), or any
      # literal under a header whose name always carries a credential
      # (`Authorization`, `Cookie`, `X-Api-Key`, any `*-Api-Key`, ...), answers
      # 400 `inline_credential`: a KnoxCall::APIError whose #code is
      # "inline_credential", and nothing is written. Reference a secret instead
      # (`Bearer {{secret:NAME}}`). A value stored before that check is refused
      # too when it is written back unchanged. See sdk/PARITY.md §11.
      #
      # A destination (`target_base_url`, a `method_configs` `target_url`) may
      # reference a Secret in a query parameter value, `?key={{secret:NAME}}` or
      # `{{secret_id:<uuid>}}`: the route proxy substitutes it when it sends the
      # request and logs only the reference, and that parameter is always sent
      # after the caller's own query. Credential material in a destination's path
      # or query, or a reference anywhere else, answers 400 `inline_credential`.
      # See sdk/PARITY.md ("A route's destination references a Secret").
      #
      # A pack's placeholder upstream (`your-store.com`, `your-org.okta.com`, ...: a
      # host a pack ships for you to replace, which belongs to whoever claims it) is
      # never served. Enabling an environment whose stored target is still one, or
      # writing one into an environment that is enabled, answers 400
      # `validation_error` naming the missing Target URL, and nothing is written. Set
      # your own `target_base_url` with `enabled: true` in the same call. See
      # sdk/PARITY.md ("Pack placeholder upstreams").
      # `signature_tolerance_sec` and the `rate_limit_requests` /
      # `rate_limit_window_sec` / `rate_limit_burst` counts are 32-bit: at most
      # 2147483647. A value the server cannot store as one answers 400
      # `validation_error` and nothing is written; do not retry it unchanged.
      # See sdk/PARITY.md ("The four integer caller controls are 32-bit").
      def upsert_environment(route_id, env_name, **input) = unwrap(@client.request("PUT", "/v1/routes/#{encode(route_id)}/environments/#{encode(env_name)}", body: input))
      # Returns {"deleted" => true}.
      def delete_environment(route_id, env_name) = unwrap(@client.request("DELETE", "/v1/routes/#{encode(route_id)}/environments/#{encode(env_name)}"))

      # -- Relay field-actions (declarative field-level encrypt/decrypt/tokenize) --

      # Bare array — no pagination.
      def list_actions(route_id) = unwrap(@client.request("GET", "/v1/routes/#{encode(route_id)}/actions"))
      # input: direction: ("request"|"response"), action: ("encrypt"|"decrypt"|
      # "tokenize"|"detokenize"), selectors: [String], plus optional key_name:,
      # data_role:, content_type:, sort_order:.
      def create_action(route_id, **input) = unwrap(@client.request("POST", "/v1/routes/#{encode(route_id)}/actions", body: input))
      def delete_action(route_id, action_id) = unwrap(@client.request("DELETE", "/v1/routes/#{encode(route_id)}/actions/#{encode(action_id)}"))
    end
  end
end
