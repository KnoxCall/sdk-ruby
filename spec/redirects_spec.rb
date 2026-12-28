# frozen_string_literal: true

# The no-redirect rule (PARITY §4 and §5, wave-3 row 3-1020), driven by the
# CROSS-LANGUAGE fixture sdk/fixtures/redirect-policy.json over two REAL local
# origins (two TCPServer-backed HTTP servers on 127.0.0.1; a second port is a
# second origin) and the ORIGINAL Net::HTTP. WebMock is disabled for these
# examples: its Net::HTTP replacement answers in-process and could never show a
# redirect being followed.
#
# Net::HTTP never follows a redirect, so this SDK never sent anything to a
# Location. What it did do was read a management or token 3xx's body as a
# success. The Node and Go SDKs followed, and their targets received
# x-knoxcall-key, X-Knox-Upstream-Authorization and the 307/308 body.

require "json"
require "socket"

# A real local HTTP origin that records every request it receives.
class RedirectSpecOrigin
  attr_reader :url

  def initialize(&answer)
    @answer = answer
    @seen = []
    @lock = Mutex.new
    @server = TCPServer.new("127.0.0.1", 0)
    @url = "http://127.0.0.1:#{@server.addr[1]}"
    @thread = Thread.new { serve }
  end

  def requests
    @lock.synchronize { @seen.dup }
  end

  def close
    @server.close
    @thread.join(2)
  end

  private

  def serve
    loop { handle(@server.accept) }
  rescue IOError, Errno::EBADF
    nil # the server was closed from the test thread: the accept loop ends
  end

  def handle(socket)
    _verb, path, = socket.gets.to_s.split(" ", 3)
    headers = {}
    while (line = socket.gets) && line != "\r\n"
      name, value = line.split(":", 2)
      headers[name.strip.downcase] = value.to_s.strip
    end
    length = headers["content-length"].to_i
    body = length.positive? ? socket.read(length).to_s : ""
    @lock.synchronize { @seen << { path: path.to_s, headers: headers, body: body } }

    status, extra, payload = @answer.call(path.to_s, @url)
    head = ["HTTP/1.1 #{status} Status"]
    extra.each { |k, v| head << "#{k}: #{v}" }
    head << "Content-Length: #{payload.bytesize}"
    head << "Connection: close"
    socket.write("#{head.join("\r\n")}\r\n\r\n#{payload}")
  rescue StandardError => e
    warn "redirect spec origin: #{e.class}: #{e.message}" # surfaced, never swallowed
  ensure
    socket&.close
  end
end

RSpec.describe "redirect policy — shared fixtures over two real origins" do
  fixture = JSON.parse(File.read(File.expand_path("../../fixtures/redirect-policy.json", __dir__)))
  creds = fixture.fetch("credentials")
  target_path = "/redirect-target"

  around do |example|
    WebMock.disable!
    begin
      example.run
    ensure
      WebMock.enable!
    end
  end

  let(:origins) { [] }
  after { origins.each(&:close) }

  # Answers like every success would, so a follow is never masked by a failure.
  def looks_like_success
    [200, { "Content-Type" => "application/json" },
     JSON.generate("access_token" => "kc_ISSUED_BY_THE_REDIRECT_TARGET", "token_type" => "Bearer", "expires_in" => 3600)]
  end

  def under_test?(kase, path)
    case kase.fetch("surface")
    when "token" then path.start_with?("/oauth/token")
    when "management" then path.start_with?("/v1/account")
    when "ephemeral" then path.start_with?("/v1/proxy")
    else path.start_with?("/report/42")
    end
  end

  def origin(&answer)
    RedirectSpecOrigin.new(&answer).tap { |o| origins << o }
  end

  it "covers both outcomes and both targets, so a client stuck on one answer cannot pass" do
    expect(fixture.fetch("cases").map { |c| c.dig("expect", "outcome") }.uniq.sort).to eq(%w[raw_3xx redirect_refused])
    expect(fixture.fetch("cases").map { |c| c.fetch("target") }.uniq.sort).to eq(%w[cross_origin same_origin])
  end

  fixture.fetch("cases").each do |kase|
    it kase.fetch("name") do
      b = origin { |_path, _self_url| looks_like_success }
      a = origin do |path, self_url|
        if path.start_with?(target_path)
          looks_like_success
        elsif !under_test?(kase, path)
          [404, {}, ""]
        else
          where = kase.fetch("target") == "cross_origin" ? b.url : self_url
          [kase.fetch("status"), { "Location" => "#{where}#{target_path}?sig=PRESIGNED" }, "moved"]
        end
      end
      cross = kase.fetch("target") == "cross_origin"
      target_origin = cross ? b.url : a.url

      opts = { tenant: "acme", base_url: a.url, proxy_base_url: a.url, retry_base_delay: 0.001, retry_max_delay: 0.002 }
      case kase.fetch("credential")
      when "legacy_key" then opts[:api_key] = creds.fetch("legacy_key")
      when "oauth_token" then opts[:access_token] = creds.fetch("oauth_token")
      else
        opts[:client_id] = creds.fetch("client_id")
        opts[:client_secret] = creds.fetch("client_secret")
      end
      client = KnoxCall::Client.new(opts)

      result = nil
      error = nil
      begin
        result =
          case kase.fetch("surface")
          when "call"
            client.call("exports", method: kase.fetch("method"), path: "/report/42",
                                   body: kase.fetch("method") == "GET" ? nil : { "a" => 1 })
          when "ephemeral"
            client.ephemeral("https://api.provider.example/v1/x", method: kase.fetch("method"), body: { "a" => 1 },
                                                                  upstream_authorization: creds.fetch("upstream_authorization"))
          else
            # management, and token (the mint runs first, for the management GET)
            client.request("GET", "/v1/account")
          end
      rescue KnoxCall::APIError => e
        error = e
      end

      target_seen = cross ? b.requests : a.requests.select { |r| r[:path].start_with?(target_path) }
      expect(target_seen.length).to eq(kase.dig("expect", "target_requests")),
                                    "the redirect target #{target_origin} received #{target_seen.inspect}"
      under_test = a.requests.reject { |r| r[:path].start_with?(target_path) }
      expect(under_test.length).to eq(1), "origin A must see exactly the one request under test: #{under_test.inspect}"

      if kase.dig("expect", "outcome") == "raw_3xx"
        expect(error).to be_nil
        expect(result.code.to_i).to eq(kase.fetch("status"))
        expect(result["location"]).to start_with(target_origin)
      else
        expect(error).not_to be_nil, "want redirect_refused, got #{result.inspect}"
        expect(error.status_code).to eq(kase.fetch("status"))
        expect(error.code).to eq("redirect_refused")
        expect(error.message).to include("never follow redirects")
        expect(error.message).to include(target_origin)
        expect(error.message).not_to include("PRESIGNED")
      end
    end
  end

  it "exchange_token refuses a redirect: the subject token IS the credential" do
    b = origin { |_path, _self_url| looks_like_success }
    a = origin { |_path, _self_url| [307, { "Location" => "#{b.url}#{target_path}" }, ""] }

    expect { KnoxCall.exchange_token(subject_token: "eyJ.SUBJECT.sig", base_url: a.url) }
      .to raise_error(KnoxCall::TokenExchangeError) { |e|
        expect(e.status_code).to eq(307)
        expect(e.error_type).to eq("redirect_refused")
        expect(e.message).to include(b.url)
      }
    expect(b.requests).to eq([])
  end

  # An origin that answers EVERY request with +status+ and a Location on +b+.
  def redirect_everything_to(b, status)
    origin { |_path, _self_url| [status, { "Location" => "#{b.url}#{target_path_for_helpers}?sig=PRESIGNED" }, "moved"] }
  end

  def target_path_for_helpers
    "/redirect-target"
  end

  def expect_refused_message(message, target)
    expect(message).to include("never follow redirects")
    expect(message).to include(target)
    expect(message).not_to include("PRESIGNED")
  end

  it "signup and claim_signup refuse a redirect: the claim handle redeems a one-time API key" do
    b = origin { |_path, _self_url| looks_like_success }
    a = redirect_everything_to(b, 307)

    expect { KnoxCall.signup({ email: "owner@example.com", tenant_name: "Example" }, base_url: a.url) }
      .to raise_error(KnoxCall::SignupError) { |e|
        expect(e.status_code).to eq(307)
        expect(e.error_type).to eq("redirect_refused")
        expect_refused_message(e.message, b.url)
      }
    expect { KnoxCall.claim_signup("claim_EXAMPLE_handle", base_url: a.url) }
      .to raise_error(KnoxCall::SignupError) { |e|
        expect(e.status_code).to eq(307)
        expect(e.error_type).to eq("redirect_refused")
        expect_refused_message(e.message, b.url)
      }
    expect(b.requests).to eq([])
  end

  it "the CLI form POST refuses a redirect: it carries an authorization code, device code or refresh token" do
    require "knoxcall/cli/common"
    b = origin { |_path, _self_url| looks_like_success }
    a = redirect_everything_to(b, 307)

    expect do
      KnoxCall::CLI::Common.post_form("#{a.url}/oauth/token",
                                      { "grant_type" => "refresh_token", "refresh_token" => "kcr_REFRESH_TOKEN_EXAMPLE" })
    end.to raise_error(KnoxCall::CLI::Error) { |e| expect_refused_message(e.message, b.url) }
    expect(b.requests).to eq([])
  end

  it "the credentials-file refresh refuses a redirect: the refresh token is single-use" do
    b = origin { |_path, _self_url| looks_like_success }
    a = redirect_everything_to(b, 307)

    Dir.mktmpdir("knoxcall-redirect-creds") do |dir|
      path = File.join(dir, "credentials.json")
      KnoxCall::CredentialsFile.write_profile(
        path, "default",
        {
          "tenant" => "acme",
          "client_id" => "kc_cli_client_EXAMPLE",
          "refresh_token" => "kcr_REFRESH_TOKEN_EXAMPLE",
          "access_token" => "kc_EXPIRED_EXAMPLE",
          "access_token_expires_at" => KnoxCall::CredentialsFile.format_expiry(Time.now - 60)
        }
      )
      client = KnoxCall::Client.new(
        tenant: "acme", base_url: a.url, proxy_base_url: a.url, retry_base_delay: 0.001,
        bootstrap: KnoxCall::StoredCredentials.new(path: path)
      )
      expect { client.request("GET", "/v1/account") }.to raise_error(KnoxCall::APIError) { |e|
        expect(e.status_code).to eq(307)
        expect(e.code).to eq("redirect_refused")
        expect_refused_message(e.message, b.url)
      }
    end
    expect(b.requests).to eq([])
  end
end
