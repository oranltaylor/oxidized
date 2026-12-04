require 'digest'
require 'net/http'
require 'nokogiri'

class Alphacxchp < Oxidized::Model
  using Refinements

  # Clone exports omit controller name, description and location.
  cmd lambda {
    Alphacxchp::Client.new(
      @node.ip, vars(:alpha_https_hostname) || @node.name,
      @node.auth[:username], @node.auth[:password],
      port: vars(:http_port) || 443, timeout: vars(:alpha_timeout) || 60
    ).fetch
  } do |cfg|
    vars(:alpha_pretty_xml) == false ? cfg : Alphacxchp.parse_config(cfg).to_xml(indent: 2)
  end

  cmd :secret do |cfg|
    doc = Alphacxchp.parse_config(cfg)
    doc.xpath('//Field').each do |field|
      next unless field['ID'].to_s.match?(/password|passphrase|community|secret|privatekey|securityname/i)

      field.content = '<hidden>'
    end
    doc.to_xml
  end

  cmd :significant_changes do |cfg|
    next cfg if cfg.to_s.empty?

    doc = Alphacxchp.parse_config(cfg)
    doc.root.remove_attribute('DateTime')
    doc.to_xml(save_with: Nokogiri::XML::Node::SaveOptions::AS_XML)
  rescue Oxidized::OxidizedError
    # Output backends can return non-XML placeholders for missing old backups.
    # Newly downloaded data is validated by Client#fetch before comparison.
    cfg
  end

  cfg :http do
    @secure = true
  end

  def self.parse_config(xml)
    raise Oxidized::OxidizedError, 'Alpha: DTD is not allowed' if xml.match?(/<!DOCTYPE/i)

    doc = Nokogiri::XML(xml) { |options| options.strict.nonet }
    unless doc.root&.name == 'Config' && doc.at_xpath('/Config/Inventory/Box/Field')
      raise Oxidized::OxidizedError, 'Alpha: response is not a controller configuration'
    end

    doc
  rescue Nokogiri::XML::SyntaxError
    raise Oxidized::OxidizedError, 'Alpha: invalid configuration XML'
  end

  class Client
    def initialize(address, hostname, username, password, port: 443, timeout: 60)
      @username = username
      @password = password
      @http = Net::HTTP.new(hostname, Integer(port), nil)
      @http.ipaddr = address
      @http.use_ssl = true
      @http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      @http.open_timeout = Float(timeout)
      @http.read_timeout = Float(timeout)
      @http.write_timeout = Float(timeout)
      @http.max_retries = 0
    end

    def fetch
      @http.start do
        login
        xml = request('download', '/api/download/CloneController').body
        Alphacxchp.parse_config(xml)
        xml
      ensure
        logout
      end
    end

    private

    def login
      response = request('new', '/', 'CX-5' => @username, 'CX-6' => 'USEnglish')
      @session = response['CX-1']
      challenge = response['CX-2']
      raise Oxidized::OxidizedError, 'Alpha: missing login challenge' if @session.to_s.empty? || challenge.to_s.empty?

      # Match the controller web client's UTF-8 bytes -> Latin-1 -> UTF-8 conversion.
      password = @password.to_s.encode('UTF-8').b.force_encoding('ISO-8859-1').encode('UTF-8')
      digest = Digest::SHA256.digest(challenge + password)
      proof = Digest::SHA256.hexdigest(@session + digest)
      response = request('logon', '/', 'CX-3' => proof)
      if response['CX-2'] != challenge
        raise Oxidized::OxidizedError, 'Alpha: remote authentication is unsupported; use a local account'
      end
      return unless response['CX-10'] == 'true'

      raise Oxidized::OxidizedError, 'Alpha: account requires a password change'
    end

    def request(verb, path = '/', headers = {})
      req = verb == 'download' ? Net::HTTP::Get.new(path) : Net::HTTP::Post.new(path)
      req['CX-0'] = verb
      req['CX-1'] = @session if @session
      req['Content-Type'] = 'application/json'
      headers.each { |key, value| req[key] = value }
      req.body = '{}' unless verb == 'download'
      response = @http.request(req)
      raise Oxidized::OxidizedError, "Alpha: #{verb} failed (HTTP #{response.code})" unless response.code == '200'

      response
    end

    def logout
      request('logoff') if @session
    rescue StandardError
      # Do not discard a valid export or mask the original failure if logout fails.
      nil
    ensure
      @session = nil
    end
  end
end
