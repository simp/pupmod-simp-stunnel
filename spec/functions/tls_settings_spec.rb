require 'spec_helper'

describe 'stunnel::tls_settings' do
  # name, ssl_version, ssl_version_min, ssl_version_max, ciphers,
  # ciphersuites, curve, curves
  def args(**overrides)
    defaults = {
      ssl_version: nil,
      ssl_version_min: nil,
      ssl_version_max: nil,
      ciphers: nil,
      ciphersuites: nil,
      curve: nil,
      curves: nil,
    }
    ['test'] + defaults.merge(overrides).values
  end

  it 'writes nothing when nothing is set' do
    is_expected.to run.with_params(*args).and_return([])
  end

  it 'writes nothing for empty lists' do
    is_expected.to run.with_params(*args(ciphers: [], ciphersuites: [], curves: [])).and_return([])
  end

  it 'writes every option that is set, in order' do
    is_expected.to run.with_params(
      *args(
        ssl_version_min: 'TLSv1.2',
        ssl_version_max: 'TLSv1.3',
        ciphers: ['ECDHE-RSA-AES256-GCM-SHA384', 'ECDHE-RSA-AES128-GCM-SHA256'],
        ciphersuites: ['TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256'],
        curves: ['X25519MLKEM768', 'X25519', 'P-256'],
      ),
    ).and_return(
      [
        'ciphers = ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256',
        'ciphersuites = TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256',
        'curves = X25519MLKEM768:X25519:P-256',
        'sslVersionMin = TLSv1.2',
        'sslVersionMax = TLSv1.3',
      ],
    )
  end

  it 'writes curve' do
    is_expected.to run.with_params(*args(curve: 'prime256v1')).and_return(['curve = prime256v1'])
  end

  it 'fails when ssl_version is combined with ssl_version_min' do
    is_expected.to run.with_params(*args(ssl_version: 'TLSv1.2', ssl_version_min: 'TLSv1.3'))
                      .and_raise_error(%r{'ssl_version' \(TLSv1.2\) cannot be combined with 'ssl_version_min' \(TLSv1.3\)\..*remove 'ssl_version'.*Hiera value})
  end

  it 'fails when ssl_version is combined with ssl_version_max' do
    is_expected.to run.with_params(*args(ssl_version: 'TLSv1.3', ssl_version_max: 'TLSv1.2'))
                      .and_raise_error(%r{cannot be combined with 'ssl_version_max' \(TLSv1.2\)})
  end

  it 'names both bounds when both are combined with ssl_version' do
    is_expected.to run.with_params(*args(ssl_version: 'TLSv1.3', ssl_version_min: 'TLSv1.2', ssl_version_max: 'TLSv1.3'))
                      .and_raise_error(%r{cannot be combined with 'ssl_version_min' \(TLSv1.2\) and 'ssl_version_max' \(TLSv1.3\)})
  end

  it 'writes only ssl_version_max when it is the only bound' do
    is_expected.to run.with_params(*args(ssl_version_max: 'TLSv1.2')).and_return(['sslVersionMax = TLSv1.2'])
  end

  it 'accepts TLSv1.3' do
    is_expected.to run.with_params(*args(ssl_version: 'TLSv1.3')).and_return(['sslVersion = TLSv1.3'])
  end

  it 'accepts all as a bound' do
    is_expected.to run.with_params(*args(ssl_version_min: 'all', ssl_version_max: 'TLSv1.2'))
                      .and_return(['sslVersionMin = all', 'sslVersionMax = TLSv1.2'])
  end

  it 'accepts equal bounds' do
    is_expected.to run.with_params(*args(ssl_version_min: 'TLSv1.3', ssl_version_max: 'TLSv1.3'))
                      .and_return(['sslVersionMin = TLSv1.3', 'sslVersionMax = TLSv1.3'])
  end

  it 'fails when ssl_version_min is above ssl_version_max' do
    is_expected.to run.with_params(*args(ssl_version_min: 'TLSv1.3', ssl_version_max: 'TLSv1.2'))
                      .and_raise_error(%r{'ssl_version_min' \(TLSv1.3\) is higher than 'ssl_version_max' \(TLSv1.2\)})
  end

  it 'fails when curve and curves are both set' do
    is_expected.to run.with_params(*args(curve: 'X25519', curves: ['P-256']))
                      .and_raise_error(%r{set only one of 'curve' and 'curves'})
  end

  context 'with an ML-KEM group' do
    let(:hybrid) { ['X25519MLKEM768', 'X25519', 'P-256'] }

    def with_openssl(version, **overrides)
      args(**overrides) + [version]
    end

    ['1.1.1k', '3.0.7', '3.2.2'].each do |version|
      it "fails in curves with OpenSSL #{version}" do
        is_expected.to run.with_params(*with_openssl(version, curves: hybrid))
                          .and_raise_error(%r{X25519MLKEM768 needs OpenSSL 3.5 or later, but this node has OpenSSL #{Regexp.escape(version)}})
      end
    end

    it 'fails in curve with OpenSSL 1.1.1k' do
      is_expected.to run.with_params(*with_openssl('1.1.1k', curve: 'SecP256r1MLKEM768'))
                        .and_raise_error(%r{SecP256r1MLKEM768 needs OpenSSL 3.5})
    end

    ['3.5.0', '3.5.10', '3.6.1'].each do |version|
      it "is written with OpenSSL #{version}" do
        is_expected.to run.with_params(*with_openssl(version, curves: hybrid))
                          .and_return(['curves = X25519MLKEM768:X25519:P-256'])
      end
    end

    it 'is written when the OpenSSL version is unknown' do
      is_expected.to run.with_params(*with_openssl(nil, curves: hybrid))
                        .and_return(['curves = X25519MLKEM768:X25519:P-256'])
    end

    it 'does not affect classic groups with OpenSSL 1.1.1k' do
      is_expected.to run.with_params(*with_openssl('1.1.1k', curves: ['X25519', 'P-256']))
                        .and_return(['curves = X25519:P-256'])
    end
  end

  ['SSLv2', 'SSLv3', 'TLSv1.4'].each do |version|
    it "rejects #{version}" do
      is_expected.to run.with_params(*args(ssl_version: version)).and_raise_error(ArgumentError)
    end
  end
end
