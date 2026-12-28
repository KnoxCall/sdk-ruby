# The KNOXCALL_INTERCEPT=observe grammar, driven by the CROSS-LANGUAGE fixture
# sdk/fixtures/intercept-observe.json (PARITY §21.1).
#
# Observe-only is the pilot switch: nothing is rerouted, and uncovered
# credentialed calls are still reported. A spelling accepted here and not in
# another SDK would leave one language rerouting production traffic while the
# operator believes it is only watching.
#
# A missing fixture FAILS rather than skips — a skipped contract test reads as
# a pass.

require "json"

RSpec.describe "KNOXCALL_INTERCEPT observe-grammar" do
  load_cases = lambda do |name|
    path = File.expand_path("../../fixtures/#{name}", __dir__)
    raise "the shared fixture must exist at #{path}" unless File.exist?(path)

    JSON.parse(File.read(path)).fetch("cases")
  end
  cases = load_cases.call("intercept-observe.json")

  around do |example|
    saved = ENV.fetch("KNOXCALL_INTERCEPT", nil)
    example.run
  ensure
    if saved.nil?
      ENV.delete("KNOXCALL_INTERCEPT")
    else
      ENV["KNOXCALL_INTERCEPT"] = saved
    end
  end

  cases.each do |c|
    it "#{c.fetch('name')} -> #{c.fetch('expect')}" do
      value = c.fetch("value")
      if value.nil?
        ENV.delete("KNOXCALL_INTERCEPT")
      else
        ENV["KNOXCALL_INTERCEPT"] = value
      end
      expect(KnoxCall::InterceptResolver.observe_mode?).to eq(c.fetch("expect"))
    end
  end

  it "the fixture is not vacuous" do
    expect(cases.map { |c| c.fetch("expect") }.uniq.sort_by(&:to_s)).to eq([false, true])
  end

  it "no value means both off and observe (one variable carries both switches)" do
    values = (cases + load_cases.call("intercept-kill-switch.json")).map { |c| c.fetch("value") }.compact
    expect(values).not_to be_empty
    values.each do |v|
      ENV["KNOXCALL_INTERCEPT"] = v
      both = KnoxCall::InterceptResolver.observe_mode? && KnoxCall::InterceptResolver.kill_switch?
      expect(both).to be(false), "KNOXCALL_INTERCEPT=#{v.inspect} is both"
    end
  end
end
