require 'spec_helper'

describe 'stunnel::connection' do
  context 'supported operating systems' do
    on_supported_os.each do |os, os_facts|
      context "on #{os}" do
        let(:facts) { os_facts }

        context 'with default parameters' do
          let(:title) { 'test_tunnel' }
          let(:params) do
            {
              connect: [2048, 2049],
              accept: '10.1.2.3:20490',
            }
          end

          it { is_expected.to compile.with_all_deps }
          it { is_expected.to create_stunnel__instance__reserve_port('20490') }
          it { is_expected.to create_class('stunnel::monolithic') }
          it do
            expected = <<~EOM
              [test_tunnel]
              connect = 2048
              connect = 2049
              accept = 10.1.2.3:20490
              client = yes
              failover = rr
              key = /etc/pki/simp_apps/stunnel/x509/private/foo.example.com.pem
              cert = /etc/pki/simp_apps/stunnel/x509/public/foo.example.com.pub
              CAfile = /etc/pki/simp_apps/stunnel/x509/cacerts/cacerts.pem
              verify = 2
              delay = no
              renegotiation = yes
              reset = yes
            EOM
            is_expected.to create_concat__fragment("stunnel_connection_#{title}").with_content(expected)
          end
        end

        context 'using iptables' do
          let(:title) { 'nfs' }
          let(:params) do
            {
              client: false,
              connect: [2049],
              accept: 20_490,
              trusted_nets: ['any'],
              firewall: true,
            }
          end

          it { is_expected.to compile.with_all_deps }
          it { is_expected.to create_stunnel__instance__reserve_port('20490') }
          it {
            is_expected.to create_iptables__listen__tcp_stateful("allow_stunnel_#{title}").with(
              trusted_nets: ['any'],
              dports: [params[:accept].to_s.split(':')[-1]],
            )
          }
        end

        context 'setting TLS version, cipher suite and group options' do
          let(:title) { 'nfs' }
          let(:params) do
            {
              client: false,
              connect: [2049],
              accept: 20_490,
              ssl_version_min: 'TLSv1.2',
              ssl_version_max: 'TLSv1.3',
              ciphersuites: ['TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256'],
              curves: ['X25519MLKEM768', 'X25519', 'P-256'],
            }
          end

          it { is_expected.to compile.with_all_deps }
          it do
            is_expected.to create_concat__fragment("stunnel_connection_#{title}").with_content(
              %r{^CAfile = .*\nciphersuites = TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256\ncurves = X25519MLKEM768:X25519:P-256\nsslVersionMin = TLSv1.2\nsslVersionMax = TLSv1.3\nverify = 2$},
            )
          end
          it { is_expected.to create_concat__fragment("stunnel_connection_#{title}").without_content(%r{^(ciphers|sslVersion) =}) }
        end

        context 'with ssl_version and ssl_version_min both set' do
          let(:title) { 'nfs' }
          let(:params) { { connect: [2049], accept: 20_490, ssl_version: 'TLSv1.3', ssl_version_min: 'TLSv1.2' } }

          it { is_expected.to compile.and_raise_error(%r{'ssl_version' \(TLSv1.3\) cannot be combined with 'ssl_version_min' \(TLSv1.2\)}) }
        end

        context 'with a global ssl_version and a per-tunnel ssl_version_min in Hiera' do
          let(:title) { 'nfs' }
          let(:hieradata) { 'ssl_version_global_min_per_tunnel' }
          let(:params) { { connect: [2049], accept: 20_490 } }

          it { is_expected.to compile.and_raise_error(%r{'ssl_version' \(TLSv1.2\) cannot be combined with 'ssl_version_min' \(TLSv1.3\).*'stunnel::connection::ssl_version'}) }
        end

        context 'with only ssl_version set' do
          let(:title) { 'nfs' }
          let(:params) { { connect: [2049], accept: 20_490, ssl_version: 'TLSv1.2' } }

          it { is_expected.to create_concat__fragment("stunnel_connection_#{title}").with_content(%r{^sslVersion = TLSv1.2$}) }
          it { is_expected.to create_concat__fragment("stunnel_connection_#{title}").without_content(%r{^sslVersionM}) }
        end

        context 'with a hybrid group in curves on a client tunnel' do
          let(:title) { 'nfs' }
          let(:params) { { client: true, connect: [2049], accept: 20_490, curves: ['X25519MLKEM768', 'X25519'] } }

          context 'with OpenSSL 1.1.1k' do
            let(:facts) { os_facts.merge(stunnel_openssl_version: '1.1.1k') }

            it { is_expected.to compile.and_raise_error(%r{X25519MLKEM768 needs OpenSSL 3.5 or later, but this node has OpenSSL 1.1.1k}) }
          end

          context 'with OpenSSL 3.5.10' do
            let(:facts) { os_facts.merge(stunnel_openssl_version: '3.5.10') }

            it { is_expected.to create_concat__fragment("stunnel_connection_#{title}").with_content(%r{^curves = X25519MLKEM768:X25519$}) }
          end

          context 'without the stunnel_openssl_version fact' do
            it { is_expected.to create_concat__fragment("stunnel_connection_#{title}").with_content(%r{^curves = X25519MLKEM768:X25519$}) }
          end
        end

        context 'with curve and curves both set' do
          let(:title) { 'nfs' }
          let(:params) { { connect: [2049], accept: 20_490, curve: 'X25519', curves: ['P-256'] } }

          it { is_expected.to compile.and_raise_error(%r{set only one of 'curve' and 'curves'}) }
        end

        context 'with ssl_version SSLv3' do
          let(:title) { 'nfs' }
          let(:params) { { connect: [2049], accept: 20_490, ssl_version: 'SSLv3' } }

          it { is_expected.to compile.and_raise_error(%r{ssl_version}) }
        end

        context 'setting ocsp options' do
          let(:title) { 'nfs' }
          let(:params) do
            {
              client: false,
              connect: [2049],
              accept: 20_490,
              trusted_nets: ['any'],
              ocsp: 'http://foo.bar.baz',
              ocsp_flags: ['NOCERTS', 'NOCHAIN'],
            }
          end

          it { is_expected.to compile.with_all_deps }
          it { is_expected.to create_concat__fragment("stunnel_connection_#{title}").with_content(%r{OCSPFlag = NOCERTS}) }
          it { is_expected.to create_concat__fragment("stunnel_connection_#{title}").with_content(%r{OCSPFlag = NOCHAIN}) }
        end

        context 'with other parameters set' do
          let(:title) { 'test_tunnel' }
          let(:params) do
            {
              connect: [2048, 2049],
              accept: '10.1.2.3:20490',
              curve: 'prime256v1',
              local: '1.2.3.4',
              options: ['SSL_OP_NETSCAPE_CHALLENGE_BUG', 'SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS'],
              protocol: 'connect',
              protocol_authentication: 'basic',
              protocol_host: '1.2.3.5:2050',
              protocol_password: 'some_password',
              protocol_username: 'some_user',
              engine_num: 1,
              exec: '/some/exec',
              execargs: ['arg1', 'arg2'],
              session_cache_timeout: 20,
              session_cache_size: 1000,
              sni: 'test.sni.server',
              ssl_version: 'TLSv1',
              stack: 1024,
              timeout_busy: 5,
              timeout_close: 10,
              timeout_connect: 15,
              timeout_idle: 20,
            }
          end

          it { is_expected.to compile.with_all_deps }

          [
            %r{sni = test.sni.server},
            %r{sessionCacheTimeout = 20},
            %r{sessionCacheSize = 1000},
            %r{renegotiation = yes},
            %r{reset = yes},
            %r{curve = prime256v1},
            %r{sslVersion = TLSv1},
            %r{options = SSL_OP_NETSCAPE_CHALLENGE_BUG},
            %r{options = SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS},
            %r{local = 1.2.3.4},
            %r{protocol = connect},
            %r{protocolAuthentication = basic},
            %r{protocolHost = 1\.2\.3\.5:2050},
            %r{protocolPassword = some_password},
            %r{protocolUsername = some_user},
            %r{engineNum = 1},
            %r{exec = /some/exec},
            %r{execargs = arg1 arg2},
            %r{pty = no},
            %r{retry = no},
            %r{stack = 1024},
            %r{TIMEOUTbusy = 5},
            %r{TIMEOUTclose = 10},
            %r{TIMEOUTconnect = 15},
            %r{TIMEOUTidle = 20},
          ].each do |exp_regex|
            it { is_expected.to create_concat__fragment("stunnel_connection_#{title}").with_content(exp_regex) }
          end
        end

        context 'with Hiera overrides' do
          let(:pre_condition) do
            <<~EOM
              stunnel::connection{ 'nfs_client':
                accept  => '127.0.0.1:2049',
                connect => ['my.nfs.host:20490'],
              }
            EOM
          end

          let(:title) { 'nfs' }
          let(:params) do
            {
              client: false,
              connect: [2049],
              accept: 20_490,
              trusted_nets: ['any'],
              # Needed to force a recompile in each context
              ocsp: ocsp,
              ocsp_flags: ['NOCERTS'],
            }
          end

          context 'global override' do
            let(:ocsp) { 'https://global.bar.baz' }
            let(:hieradata) { 'defined_type_global_override' }

            it { is_expected.to compile.with_all_deps }
            it {
              is_expected.to create_stunnel__connection(title).with(
                app_pki_cacert: '/some/global/cacerts.pem',
                app_pki_cert: '/some/global/test.pub',
                app_pki_crl: '/some/global/crl',
                app_pki_key: '/some/global/test.pem',
                curve: 'prime256v1',
                delay: true,
                engine_num: 1,
                exec: '/some/exec',
                execargs: ['arg1', 'arg2'],
                failover: 'prio',
                firewall: true,
                local: '1.2.3.4',
                options: ['SSL_OP_NETSCAPE_CHALLENGE_BUG' ],
                ocsp: 'https://global.bar.baz',
                ocsp_flags: [ 'NOCERTS' ],
                openssl_cipher_suite: [ 'AES128-SHA256' ],
                protocol: 'connect',
                protocol_authentication: 'basic',
                protocol_host: '1.2.3.5:2050',
                protocol_password: 'some_password',
                protocol_username: 'some_user',
                pty: true,
                renegotiation: false,
                reset: false,
                retry: true,
                session_cache_size: 20,
                session_cache_timeout: 1000,
                sni: 'global.sni.server',
                ssl_version: 'TLSv1',
                stack: 1024,
                timeout_busy: 5,
                timeout_close: 10,
                timeout_connect: 15,
                timeout_idle: 20,
                trusted_nets: [ 'any' ],
                verify: 4,
              )
            }

            it {
              is_expected.to create_stunnel__connection('nfs_client').with(
                app_pki_cacert: '/some/global/cacerts.pem',
                app_pki_cert: '/some/global/test.pub',
                app_pki_crl: '/some/global/crl',
                app_pki_key: '/some/global/test.pem',
                curve: 'prime256v1',
                delay: true,
                engine_num: 1,
                exec: '/some/exec',
                execargs: ['arg1', 'arg2'],
                failover: 'prio',
                firewall: true,
                local: '1.2.3.4',
                ocsp: 'http://foo.bar.baz',
                ocsp_flags: [ 'NOCHAIN' ],
                openssl_cipher_suite: [ 'AES128-SHA256' ],
                options: ['SSL_OP_NETSCAPE_CHALLENGE_BUG' ],
                protocol: 'connect',
                protocol_authentication: 'basic',
                protocol_host: '1.2.3.5:2050',
                protocol_password: 'some_password',
                protocol_username: 'some_user',
                pty: true,
                renegotiation: false,
                reset: false,
                retry: true,
                session_cache_size: 20,
                session_cache_timeout: 1000,
                sni: 'global.sni.server',
                ssl_version: 'TLSv1',
                stack: 1024,
                timeout_busy: 5,
                timeout_close: 10,
                timeout_connect: 15,
                timeout_idle: 20,
                trusted_nets: [ '1.2.3.0/24' ],
                verify: 4,
              )
            }
          end

          context 'specific override' do
            let(:ocsp) { 'https://specific.bar.baz' }
            let(:hieradata) { 'defined_type_specific_override' }

            it { is_expected.to compile.with_all_deps }
            it { is_expected.to create_stunnel__connection(title).with_ssl_version('all') }
            it { is_expected.to create_stunnel__connection('nfs_client').with_ssl_version('TLSv1') }
          end
        end
      end
    end
  end
end
