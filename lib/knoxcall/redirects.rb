require "uri"

module KnoxCall
  # The SDK never follows a redirect (PARITY §4 and §5; wave-3 row 3-1020).
  #
  # WHY. The Node and Go SDKs followed a relayed 3xx by default and re-sent
  # +x-knoxcall-key+ and +X-Knox-Upstream-Authorization+ (and, on a 307/308,
  # the body) to the host the +Location+ named: both libraries drop
  # +Authorization+ across origins and copy every other header. The data plane
  # relays an upstream's 3xx with its +Location+, and a tenant chooses the
  # upstream. Net::HTTP never follows a redirect, so this SDK never sent
  # anything to a +Location+; what it did do was read a management or token
  # 3xx's body as a success.
  #
  # THE RULE, identical in all five SDKs:
  # - nothing is ever sent to a +Location+, same-origin included;
  # - +call+ / +ephemeral+ return the 3xx raw (the upstream's status belongs
  #   to the caller, PARITY §5);
  # - every other request that carries a credential (management, the token
  #   endpoint, the credentials-file refresh, +exchange_token+, the CLI)
  #   raises +redirect_refused+ naming the target ORIGIN. The full +Location+
  #   is never echoed: it can carry a presigned signature.
  #
  # Guard: spec/redirects_spec.rb drives the real client over two real local
  # origins from sdk/fixtures/redirect-policy.json.
  module Redirects
    # The machine code on every refused redirect, in all five SDKs.
    REFUSED = "redirect_refused".freeze

    module_function

    # A redirect: any 3xx except 304 Not Modified, which is not a redirect.
    def redirect?(status)
      status = status.to_i
      status >= 300 && status < 400 && status != 304
    end

    # scheme://host[:port] of where a Location points, resolved against the request URL.
    def target_origin(request_url, location)
      return "(no Location header)" if location.nil? || location.to_s.empty?

      origin_of(URI.join(request_url.to_s, location.to_s))
    rescue URI::Error
      "(an unparseable Location)"
    end

    # The one message, so all five SDKs say the same thing.
    def message(status, request_url, location)
      from = begin
        origin_of(URI.parse(request_url.to_s))
      rescue URI::Error
        request_url.to_s
      end
      "refused to follow a #{status} redirect from #{from} to #{target_origin(request_url, location)}: " \
        "KnoxCall SDKs never follow redirects, so no credential is re-sent (PARITY §4). Check the base URL."
    end

    # Raise the base API error when a credential-bearing, non-data-plane
    # request was answered with a redirect; return nil otherwise.
    def refuse!(request_url, resp)
      status = resp.code.to_i
      return nil unless redirect?(status)

      headers = {}
      resp.each_header { |k, v| headers[k.downcase] = v }
      raise APIError.new(
        message(status, request_url, headers["location"]),
        status,
        headers: headers,
        body: resp.body,
        code: REFUSED,
        request_id: headers["x-request-id"]
      )
    end

    def origin_of(uri)
      default_port = uri.scheme == "https" ? 443 : 80
      port = uri.port && uri.port != default_port ? ":#{uri.port}" : ""
      "#{uri.scheme}://#{uri.host}#{port}"
    end
  end
end
