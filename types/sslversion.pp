# @summary TLS protocol versions accepted by stunnel's `sslVersion`,
#   `sslVersionMin` and `sslVersionMax` options
#
# `all` means every version the linked OpenSSL library supports. SSLv2 and
# SSLv3 are not accepted: OpenSSL on every supported release has removed them.
type Stunnel::SslVersion = Enum['all', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']
