# AI Gateway control plane in Test mode — wave-3 row 3-87 (sdk/PARITY.md §11).
#
# Gateways, agents, agent tokens and the firewall/PII policies are not
# partitioned by mode on the server: each tenant has ONE copy, the one Live
# traffic uses. So a Test-mode credential reads them and is refused
# `403 ai_gateway_live_only` on every write. MCP servers ARE partitioned, so
# their writes still answer.
#
# The SDK needs no code for this — the mapper keys on STATUS (PARITY §16) — so
# this pins what a caller sees: a KnoxCall::PermissionDeniedError carrying the
# code and the request id, sent once, while a read through the same client
# still unwraps the real {data, meta} envelope.

RSpec.describe "KnoxCall AI Gateway in Test mode" do
  LIVE_ONLY_API = "https://sandbox.example.test".freeze

  LIVE_ONLY_BODY = {
    error: {
      type: "ai_gateway_live_only",
      message: "AI Gateway configuration (gateways, agents, agent tokens, firewall and PII policies) " \
               "is shared with Live mode, so a Test-mode credential can read it but not change it. " \
               "Make this change with a Live API key on api.knoxcall.com.",
      request_id: "req_live_only"
    }
  }.freeze

  def test_mode_client
    KnoxCall::Client.new(
      tenant: "acme",
      base_url: LIVE_ONLY_API,
      proxy_base_url: "https://sandbox-acme.example.test",
      api_key: "kc_test_x",
      retry_base_delay: 0.001
    )
  end

  def refuse(method, path)
    stub_request(method, "#{LIVE_ONLY_API}#{path}").to_return(
      status: 403, body: JSON.generate(LIVE_ONLY_BODY),
      headers: { "Content-Type" => "application/json", "X-Request-Id" => "req_live_only" }
    )
  end

  REFUSED = {
    "create_gateway" => [:post, "/v1/ai-gateway/gateways", ->(gw) { gw.create_gateway(name: "Prod", slug: "prod") }],
    "update_gateway" => [:patch, "/v1/ai-gateway/gateways/gw_1", ->(gw) { gw.update_gateway("gw_1", name: "Prod 2") }],
    "delete_gateway" => [:delete, "/v1/ai-gateway/gateways/gw_1", ->(gw) { gw.delete_gateway("gw_1") }],
    "create_agent" => [:post, "/v1/ai-gateway/gateways/gw_1/agents",
                       ->(gw) { gw.create_agent("gw_1", name: "Copilot", slug: "copilot") }],
    "update_agent" => [:patch, "/v1/ai-gateway/agents/ag_live",
                       ->(gw) { gw.update_agent("ag_live", firewall_policy_id: nil, pii_redact_policy_id: nil) }],
    "delete_agent" => [:delete, "/v1/ai-gateway/agents/ag_live", ->(gw) { gw.delete_agent("ag_live") }],
    "mint_token" => [:post, "/v1/ai-gateway/agents/ag_live/tokens", ->(gw) { gw.mint_token("ag_live", kind: "agent") }],
    "revoke_token" => [:delete, "/v1/ai-gateway/agents/ag_live/tokens/tok_1", ->(gw) { gw.revoke_token("ag_live", "tok_1") }],
    "revoke_gateway_token" => [:delete, "/v1/ai-gateway/gateways/gw_1/tokens/tok_1",
                               ->(gw) { gw.revoke_gateway_token("gw_1", "tok_1") }],
    "delete_firewall_policy" => [:delete, "/v1/ai-gateway/firewall-policies/fp_1", ->(gw) { gw.delete_firewall_policy("fp_1") }],
    "delete_pii_policy" => [:delete, "/v1/ai-gateway/pii-policies/pp_1", ->(gw) { gw.delete_pii_policy("pp_1") }],
    "delete_pii_recognizer" => [:delete, "/v1/ai-gateway/pii-recognizers/rc_1", ->(gw) { gw.delete_pii_recognizer("rc_1") }]
  }.freeze

  REFUSED.each do |name, (verb, path, call)|
    it "#{name} raises a typed PermissionDeniedError carrying ai_gateway_live_only, sent once" do
      stub = refuse(verb, path)

      expect { call.call(test_mode_client.ai_gateway) }.to raise_error(KnoxCall::PermissionDeniedError) { |e|
        expect(e.status_code).to eq(403)
        expect(e.code).to eq("ai_gateway_live_only")
        expect(e.request_id).to eq("req_live_only")
      }
      # A 403 is not retryable: the same Test credential gets the same answer.
      expect(stub).to have_been_requested.once
    end
  end

  it "a read through the same Test-mode client still returns the row" do
    stub_request(:get, "#{LIVE_ONLY_API}/v1/ai-gateway/agents/ag_live").to_return(
      status: 200, headers: { "Content-Type" => "application/json" },
      body: JSON.generate({ data: { id: "ag_live", firewall_policy_id: "fp_1" }, meta: { request_id: "req_read" } })
    )

    agent = test_mode_client.ai_gateway.get_agent("ag_live")

    expect(agent["id"]).to eq("ag_live")
    expect(agent["firewall_policy_id"]).to eq("fp_1")
  end

  it "an MCP server write is not refused: MCP servers are partitioned by mode" do
    stub_request(:patch, "#{LIVE_ONLY_API}/v1/ai-gateway/mcp-servers/mcp_test").to_return(
      status: 200, headers: { "Content-Type" => "application/json" },
      body: JSON.generate({ data: { id: "mcp_test", name: "tools" }, meta: { request_id: "req_mcp" } })
    )

    server = test_mode_client.ai_gateway.update_mcp_server("mcp_test", name: "tools")

    expect(server["id"]).to eq("mcp_test")
  end
end
