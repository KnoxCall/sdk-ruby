module KnoxCall
  module Resources
    class Clients
      include UnwrapsEnvelope

      def initialize(client) = @client = client

      # Paginated. Params: page (default 1), per_page (default 20, max 100).
      # Returns the {data, meta} envelope.
      def list(**params) = @client.request("GET", "/v1/clients", query: params.empty? ? nil : params)

      # Yield every calling client, walking pages transparently. Returns a
      # lazy Enumerator when no block is given.
      def each(**params, &block)
        enum = paginate(params) { |p| list(**p) }
        block ? enum.each(&block) : enum
      end

      def get(client_id) = unwrap(@client.request("GET", "/v1/clients/#{encode(client_id)}"))
      def create(**input) = unwrap(@client.request("POST", "/v1/clients", body: input))
      def update(client_id, **input) = unwrap(@client.request("PATCH", "/v1/clients/#{encode(client_id)}", body: input))
      # Returns {"deleted" => true}.
      def delete(client_id) = unwrap(@client.request("DELETE", "/v1/clients/#{encode(client_id)}"))

      # Bare array — no pagination. Secret material is redacted server-side.
      def list_credentials(client_id) = unwrap(@client.request("GET", "/v1/clients/#{encode(client_id)}/credentials"))
      # kind: "ip" with data: { value: "<IP or CIDR>" }. kind "mtls_thumbprint"
      # is retired: the server answers 400 and this raises KnoxCall::APIError
      # whose code is "credential_kind_retired". A listed credential carries
      # "retired" (true on an old mtls_thumbprint row, which can be deleted).
      def create_credential(client_id, kind:, label:, data: nil)
        body = { kind: kind, label: label }
        body[:data] = data if data
        unwrap(@client.request("POST", "/v1/clients/#{encode(client_id)}/credentials", body: body))
      end
      def update_credential(client_id, credential_id, **input) = unwrap(@client.request("PATCH", "/v1/clients/#{encode(client_id)}/credentials/#{encode(credential_id)}", body: input))
      # Returns {"deleted" => true}.
      def delete_credential(client_id, credential_id) = unwrap(@client.request("DELETE", "/v1/clients/#{encode(client_id)}/credentials/#{encode(credential_id)}"))
    end
  end
end
