require_relative 'model_helper'
require 'oxidized/model/alphacxchp'

ALPHA_TEST_XML = '<Config Version="3" App="v8.31" DateTime="2026-01-01 01:00:00">' \
                 '<Inventory><Box ID="Controller"><Field ID="ReadCommunity1">test-only</Field>' \
                 '<Field ID="ACInputVoltageHighAlarmThreshold">253</Field></Box></Inventory></Config>'.freeze

describe Alphacxchp do
  before do
    init_model_helper
    @http = mock('https')
    Net::HTTP.expects(:new).with('controller.example.net', 443, nil).returns(@http)
    @http.expects(:ipaddr=).with('192.0.2.1')
    @http.expects(:use_ssl=).with(true)
    @http.expects(:verify_mode=).with(OpenSSL::SSL::VERIFY_PEER)
    %i[open_timeout= read_timeout= write_timeout=].each { |method| @http.expects(method).with(60.0) }
    @http.expects(:max_retries=).with(0)
    @http.define_singleton_method(:start) { |&block| block.call }
    @client = Alphacxchp::Client.new('192.0.2.1', 'controller.example.net', 'backup', 'test-password')
  end

  def response(code = '200', headers = {}, body = '')
    result = Net::HTTPResponse.new('1.1', code, 'test')
    headers.each { |key, value| result[key] = value }
    result.stubs(:body).returns(body)
    result
  end

  def expect_request(verb, result, &check)
    @http.expects(:request).with do |request|
      request['CX-0'] == verb && (!check || check.call(request))
    end.returns(result)
  end

  def login
    expect_request('new', response('200', 'CX-1' => 'session', 'CX-2' => 'challenge')) do |req|
      req.path == '/' && req['CX-5'] == 'backup' && req['CX-1'].nil?
    end
    digest = Digest::SHA256.hexdigest('session' + Digest::SHA256.digest('challengetest-password'))
    expect_request('logon', response('200', 'CX-2' => 'challenge')) do |req|
      req['CX-1'] == 'session' && req['CX-3'] == digest && !req.body.include?('test-password')
    end
  end

  it 'downloads unchanged clone XML over verified HTTPS and logs out' do
    login
    expect_request('download', response('200', {}, ALPHA_TEST_XML)) do |req|
      req.is_a?(Net::HTTP::Get) && req.path == '/api/download/CloneController' && req['CX-1'] == 'session'
    end
    expect_request('logoff', response)
    _(@client.fetch).must_equal ALPHA_TEST_XML
  end

  it 'rejects a successful HTTP login page as a backup and still logs out' do
    login
    expect_request('download', response('200', {}, '<html><body>Login</body></html>'))
    expect_request('logoff', response)
    _(-> { @client.fetch }).must_raise Oxidized::OxidizedError
  end

  it 'does not follow a redirect with session headers' do
    login
    expect_request('download', response('302', 'Location' => 'https://other.example.net/'))
    expect_request('logoff', response)
    _(-> { @client.fetch }).must_raise Oxidized::OxidizedError
  end

  it 'fails authentication without attempting export and logs out' do
    expect_request('new', response('200', 'CX-1' => 'session', 'CX-2' => 'challenge'))
    expect_request('logon', response('403'))
    expect_request('logoff', response)
    _(-> { @client.fetch }).must_raise Oxidized::OxidizedError
  end

  it 'rejects missing challenge fields' do
    expect_request('new', response)
    _(-> { @client.fetch }).must_raise Oxidized::OxidizedError
  end

  it 'rejects remote authentication instead of treating the challenge as success' do
    expect_request('new', response('200', 'CX-1' => 'session', 'CX-2' => 'challenge'))
    expect_request('logon', response('200', 'CX-2' => 'different'))
    expect_request('logoff', response)
    _(-> { @client.fetch }).must_raise Oxidized::OxidizedError
  end

  it 'refuses accounts requiring password changes without changing credentials' do
    expect_request('new', response('200', 'CX-1' => 'session', 'CX-2' => 'challenge'))
    expect_request('logon', response('200', 'CX-2' => 'challenge', 'CX-10' => 'true'))
    expect_request('logoff', response)
    _(-> { @client.fetch }).must_raise Oxidized::OxidizedError
  end

  it 'preserves a valid backup if logout fails' do
    login
    expect_request('download', response('200', {}, ALPHA_TEST_XML))
    expect_request('logoff', response('500'))
    _(@client.fetch).must_equal ALPHA_TEST_XML
  end

  it 'propagates export timeouts and attempts logout' do
    login
    @http.expects(:request).with { |req| req['CX-0'] == 'download' }.raises(Net::ReadTimeout)
    expect_request('logoff', response)
    _(-> { @client.fetch }).must_raise Net::ReadTimeout
  end

  it 'rejects truncated XML and DTDs' do
    _(-> { Alphacxchp.parse_config('<Config><Inventory>') }).must_raise Oxidized::OxidizedError
    _(-> { Alphacxchp.parse_config('<!DOCTYPE Config>' + ALPHA_TEST_XML) }).must_raise Oxidized::OxidizedError
  end

  it 'redacts secret values without removing operational settings' do
    model = Alphacxchp.new
    result = model.instance_exec(ALPHA_TEST_XML, &Alphacxchp.cmds[:secret].first)
    doc = Nokogiri::XML(result)
    _(doc.at_xpath('//Field[@ID="ReadCommunity1"]').text).must_equal '<hidden>'
    _(doc.at_xpath('//Field[@ID="ACInputVoltageHighAlarmThreshold"]').text).must_equal '253'
  end

  it 'formats settings on separate lines while preserving their IDs, values and order' do
    model = Alphacxchp.new
    model.stubs(:vars).with(:alpha_pretty_xml).returns(nil)
    block = Alphacxchp.cmds[:cmd].first[:block]
    result = model.instance_exec(ALPHA_TEST_XML, &block)
    _(result.lines.grep(/<Field /).size).must_equal 2
    original = Alphacxchp.parse_config(ALPHA_TEST_XML)
    formatted = Alphacxchp.parse_config(result)
    _(formatted.xpath('//Field').map { |f| [f['ID'], f.text] }).must_equal(
      original.xpath('//Field').map { |f| [f['ID'], f.text] }
    )
    filter = Alphacxchp.cmds[:significant_changes].first
    _(model.instance_exec(result, &filter)).wont_equal model.instance_exec(ALPHA_TEST_XML, &filter)
    model.stubs(:vars).with(:alpha_pretty_xml).returns(false)
    _(model.instance_exec(ALPHA_TEST_XML, &block)).must_equal ALPHA_TEST_XML
  end

  it 'accepts an absent previous backup during the first significant-change comparison' do
    model = Alphacxchp.new
    filter = Alphacxchp.cmds[:significant_changes].first
    _(model.instance_exec('', &filter)).must_equal ''
    _(model.instance_exec(nil, &filter)).must_be_nil
    _(model.instance_exec('node not found', &filter)).must_equal 'node not found'
    _(model.instance_exec('<Config>', &filter)).must_equal '<Config>'
  end

  it 'ignores only export timestamps for significant-change comparison' do
    model = Alphacxchp.new
    filter = Alphacxchp.cmds[:significant_changes].first
    first = model.instance_exec(ALPHA_TEST_XML, &filter)
    later = model.instance_exec(ALPHA_TEST_XML.sub('01:00:00', '02:00:00'), &filter)
    changed = model.instance_exec(ALPHA_TEST_XML.sub('253', '254'), &filter)
    _(first).must_equal later
    _(first).wont_equal changed
  end
end
