# frozen_string_literal: true
require 'net/pop'
require 'test/unit'
require 'digest/md5'

class TestPOP < Test::Unit::TestCase
  def setup
    @users = {'user' => 'pass' }
    @ok_user = 'user'
    @stamp_base = "#{$$}.#{Time.now.to_i}@localhost"
  end

  def test_pop_auth_ok
    pop_test(false) do |pop|
      assert_instance_of Net::POP3, pop
      assert_nothing_raised do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_pop_auth_ng
    pop_test(false) do |pop|
      assert_instance_of Net::POP3, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, 'bad password')
      end
    end
  end

  def test_apop_ok
    pop_test(@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_nothing_raised do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_apop_ng
    pop_test(@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, 'bad password')
      end
    end
  end

  def test_apop_invalid
    pop_test("\x80"+@stamp_base) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_apop_invalid_at
    pop_test(@stamp_base.sub('@', '.')) do |pop|
      assert_instance_of Net::APOP, pop
      assert_raise Net::POPAuthenticationError do
        pop.start(@ok_user, @users[@ok_user])
      end
    end
  end

  def test_pop_user_crlf_injection
    pop_test(false) do |pop|
      assert_raise ArgumentError do
        pop.start("user\r\nDELE 1", @users[@ok_user])
      end
    end
  end

  def test_pop_pass_crlf_injection
    pop_test(false) do |pop|
      assert_raise ArgumentError do
        pop.start(@ok_user, "pass\r\nDELE 1")
      end
    end
  end

  def test_apop_crlf_injection
    pop_test(@stamp_base) do |pop|
      assert_raise ArgumentError do
        pop.start("user\r\nDELE 1", @users[@ok_user])
      end
    end
  end

  def test_inspect_default_port
    pop = Net::POP3.new('localhost')
    assert_equal '#<Net::POP3 localhost:110 open=false>', pop.inspect
    pop.enable_ssl
    assert_equal '#<Net::POP3 localhost:995 open=false>', pop.inspect
  end

  def test_popmail
    # totally not representative of real messages, but
    # enough to test frozen bugs
    lines = [ "[ruby-core:85210]" , "[Bug #14416]" ].freeze
    command = Object.new
    command.instance_variable_set(:@lines, lines)

    def command.retr(n)
      @lines.each { |l| yield "#{l}\r\n" }
    end

    def command.top(number, nl)
      @lines.each do |l|
        yield "#{l}\r\n"
        break if (nl -= 1) <= 0
      end
    end

    net_pop = :unused
    popmail = Net::POPMail.new(1, 123, net_pop, command)
    res = popmail.pop
    assert_equal "[ruby-core:85210]\r\n[Bug #14416]\r\n", res
    assert_not_predicate res, :frozen?

    res = popmail.top(1)
    assert_equal "[ruby-core:85210]\r\n", res
    assert_not_predicate res, :frozen?
  end

  PQC_HOST = '127.0.0.1'
  PQC_GROUP = 'X25519MLKEM768'

  def test_pop3s_pqc
    unless defined?(OpenSSL::SSL) &&
           OpenSSL::SSL::SSLContext.method_defined?(:groups=) &&
           OpenSSL::SSL::SSLContext.method_defined?(:sigalgs=) &&
           OpenSSL::SSL::SSLSocket.method_defined?(:group) &&
           OpenSSL::SSL::SSLSocket.method_defined?(:sigalg)
      omit 'OpenSSL cannot configure and report the group and signature algorithm'
    end

    ctx = OpenSSL::SSL::SSLContext.new
    begin
      ctx.groups = PQC_GROUP
      ctx.sigalgs = 'mldsa65'
      ca_key = OpenSSL::PKey.generate_key('ML-DSA-65')
    rescue OpenSSL::SSL::SSLError, OpenSSL::PKey::PKeyError => e
      omit "ML-KEM or ML-DSA unavailable: #{e.message}"
    end
    ca = pqc_certificate(1, 'Test CA', ca_key, nil, ca_key)
    ctx.key = OpenSSL::PKey.generate_key('ML-DSA-65')
    ctx.cert = pqc_certificate(2, PQC_HOST, ctx.key, ca, ca_key)
    ctx.min_version = ctx.max_version = :TLS1_3
    store = OpenSSL::X509::Store.new
    store.add_cert(ca)
    params = {verify_mode: OpenSSL::SSL::VERIFY_PEER, verify_hostname: true, cert_store: store}

    # System policy can exclude PQC from the client's default algorithms.
    # Only probe OpenSSL here, so POP3S failures are never omitted.
    begin
      with_pqc_server(ctx, probe: true) do |port|
        client = OpenSSL::SSL::SSLContext.new
        client.set_params(params)
        TCPSocket.open(PQC_HOST, port) do |sock|
          ssl = OpenSSL::SSL::SSLSocket.new(sock, client)
          ssl.hostname = PQC_HOST
          ssl.connect
          ssl.post_connection_check(PQC_HOST)
          assert_equal 'OK', ssl.read(2)
        end
      end
    rescue OpenSSL::SSL::SSLError => e
      raise unless /unsupported protocol|no (?:suitable|shared) (?:key share|signature algorithm|cipher)/i.match?(e.message)
      omit "PQC handshake unavailable: #{e.message}"
    end

    with_pqc_server(ctx) do |port|
      pop = Net::POP3.new(PQC_HOST, port)
      pop.open_timeout = pop.read_timeout = 5
      pop.enable_ssl(params)
      pop.start(@ok_user, @users[@ok_user]) do
        assert_equal 1, pop.n_mails
      end
    end
  end

  def with_pqc_server(ctx, probe: false)
    tcp = TCPServer.new(PQC_HOST, 0)
    server = Thread.new do
      sock = tcp.accept
      begin
        ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
        ssl.accept
        if probe
          ssl.write 'OK'
        else
          pop_server_loop(ssl, false)
        end
        [ssl.ssl_version, ssl.group, ssl.sigalg]
      ensure
        sock.close
      end
    end
    server.report_on_exception = false if probe
    Timeout.timeout(10) { yield tcp.addr[1] }
    assert_not_nil server.join(5), 'POP3S server did not finish'
    assert_equal ['TLSv1.3', PQC_GROUP, 'mldsa65'], server.value
  ensure
    tcp&.close
    # Collect the server's specific negotiation error before handling a generic alert.
    server.kill.join(5) if server && !server.join(1)
  end

  def pqc_certificate(serial, cn, key, ca, ca_key)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = serial
    cert.subject = OpenSSL::X509::Name.parse("/CN=#{cn}")
    cert.issuer = ca ? ca.subject : cert.subject
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    ef = OpenSSL::X509::ExtensionFactory.new(ca || cert, cert)
    if ca
      cert.add_extension(ef.create_extension('subjectAltName', "IP:#{PQC_HOST}"))
    else
      cert.add_extension(ef.create_extension('basicConstraints', 'CA:TRUE', true))
      cert.add_extension(ef.create_extension('keyUsage', 'keyCertSign,cRLSign', true))
    end
    cert.sign(ca_key, nil)
    cert
  end

  def pop_test(apop=false)
    host = 'localhost'
    server = TCPServer.new(host, 0)
    port = server.addr[1]
    server_thread = Thread.start do
      sock = server.accept
      begin
        pop_server_loop(sock, apop)
      ensure
        sock.close
      end
    end
    client_thread = Thread.start do
      begin
        begin
          pop = Net::POP3::APOP(apop).new(host, port)
          #pop.set_debug_output $stderr
          yield pop
        ensure
          begin
            pop.finish
          rescue IOError
            raise unless $!.message == "POP session not yet started"
          end
        end
      ensure
        server.close
      end
    end
    assert_join_threads([client_thread, server_thread])
  end

  def pop_server_loop(sock, apop)
    if apop
      sock.print "+OK ready <#{apop}>\r\n"
    else
      sock.print "+OK ready\r\n"
    end
    user = nil
    while line = sock.gets
      case line
      when /^USER (.+)\r\n/
        user = $1
        if @users.key?(user)
          sock.print "+OK\r\n"
        else
          sock.print "-ERR unknown user\r\n"
        end
      when /^PASS (.+)\r\n/
        if @users[user] == $1
          sock.print "+OK\r\n"
        else
          sock.print "-ERR invalid password\r\n"
        end
      when /^APOP (.+) (.+)\r\n/
        user = $1
        if apop && Digest::MD5.hexdigest("<#{apop}>#{@users[user]}") == $2
          sock.print "+OK\r\n"
        else
          sock.print "-ERR authentication failed\r\n"
        end
      when /^STAT\r\n/
        sock.print "+OK 1 100\r\n"
      when /^QUIT/
        sock.print "+OK bye\r\n"
        return
      else
        sock.print "-ERR command not recognized\r\n"
        return
      end
    end
  end
end
