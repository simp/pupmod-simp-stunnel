require 'spec_helper_acceptance'

test_name 'TLS options'

describe 'TLS options' do
  hosts.each do |host|
    context "on #{host}" do
      let(:port) { 34_430 }
      let(:conf) { '/etc/stunnel/stunnel_managed_by_puppet_tlstest.conf' }
      let(:hieradata) do
        {
          'simp_options::firewall'    => false,
          'simp_options::pki'         => true,
          'simp_options::pki::source' => '/etc/pki/simp-testing/pki/',
        }
      end

      def manifest(extra = '')
        <<~EOF
          stunnel::instance { 'tlstest':
            client  => false,
            connect => [1234],
            accept  => #{port},
            #{extra}
          }
        EOF
      end

      # Returns the s_client output. The handshake completes before stunnel
      # connects to the (closed) backend port, so it shows what was negotiated.
      def handshake(host, args)
        on(host, "echo | timeout 10 openssl s_client -connect localhost:#{port} #{args} 2>&1", accept_all_exit_codes: true).stdout
      end

      def protocol(output)
        output[%r{New, (TLSv1\.\d|\(NONE\))}, 1]
      end

      context 'with the default TLS options' do
        it 'applies' do
          set_hieradata_on(host, hieradata)
          apply_manifest_on(host, manifest, catch_failures: true)
          apply_manifest_on(host, manifest, catch_changes: true)
        end

        it 'does not write ciphers or a TLS version' do
          content = on(host, "cat #{conf}").stdout
          expect(content).not_to match(%r{^(ciphers|ciphersuites|curves?|sslVersion\w*) =})
        end

        it 'negotiates TLS 1.3' do
          expect(protocol(handshake(host, ''))).to eq('TLSv1.3')
        end

        it 'still allows TLS 1.2, as the system crypto policy does' do
          expect(protocol(handshake(host, '-tls1_2'))).to eq('TLSv1.2')
        end
      end

      context 'with ssl_version_min and ciphersuites set' do
        let(:extra) do
          "ssl_version_min => 'TLSv1.3', ciphersuites => ['TLS_AES_128_GCM_SHA256'],"
        end

        it 'applies' do
          apply_manifest_on(host, manifest(extra), catch_failures: true)
          apply_manifest_on(host, manifest(extra), catch_changes: true)
        end

        it 'refuses TLS 1.2' do
          expect(protocol(handshake(host, '-tls1_2'))).not_to eq('TLSv1.2')
        end

        it 'negotiates TLS 1.3 with the configured cipher suite' do
          output = handshake(host, '-tls1_3')
          expect(protocol(output)).to eq('TLSv1.3')
          expect(output).to include('Cipher is TLS_AES_128_GCM_SHA256')
        end
      end

      context 'with ssl_version set to TLSv1.3' do
        it 'applies' do
          apply_manifest_on(host, manifest("ssl_version => 'TLSv1.3',"), catch_failures: true)
        end

        it 'refuses TLS 1.2 and negotiates TLS 1.3' do
          expect(protocol(handshake(host, '-tls1_2'))).not_to eq('TLSv1.2')
          expect(protocol(handshake(host, '-tls1_3'))).to eq('TLSv1.3')
        end
      end

      context 'with a post-quantum hybrid group and classic fallbacks in curves' do
        let(:extra) { "curves => ['X25519MLKEM768', 'X25519', 'P-256']," }

        before(:each) do
          groups = on(host, 'openssl list -tls-groups', accept_all_exit_codes: true).stdout
          skip('OpenSSL on this host does not support X25519MLKEM768') unless groups.include?('X25519MLKEM768')
        end

        it 'applies' do
          apply_manifest_on(host, manifest(extra), catch_failures: true)
          apply_manifest_on(host, manifest(extra), catch_changes: true)
        end

        it 'negotiates the hybrid group with a client that offers it' do
          expect(handshake(host, '-groups X25519MLKEM768:X25519')).to match(%r{Negotiated TLS1.3 group: X25519MLKEM768})
        end

        it 'falls back for a client that does not offer it' do
          output = handshake(host, '-groups X25519')
          expect(protocol(output)).to eq('TLSv1.3')
          expect(output).not_to include('MLKEM')
        end
      end

      context 'clean up' do
        it 'stops the test instance' do
          on(host, 'puppet resource service stunnel_managed_by_puppet_tlstest ensure=stopped enable=false')
          on(host, "rm -f #{conf}")
        end
      end
    end
  end
end
