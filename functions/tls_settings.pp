# @summary Validate a tunnel's TLS parameters and return the matching stunnel
#   service options, in the order they are written
#
# A parameter that is `undef` (or an empty Array) is not written, so the
# stunnel default applies. On EL, that default follows the system crypto
# policy.
#
# @api private
#
# @param name
#   The tunnel name, used in error messages
#
# @param ssl_version
#   Written as `sslVersion`. Cannot be combined with `ssl_version_min` or
#   `ssl_version_max`: stunnel treats `sslVersion` as setting both, and the
#   result of combining them depends on line order.
#
# @param ssl_version_min
#   Written as `sslVersionMin`
#
# @param ssl_version_max
#   Written as `sslVersionMax`
#
# @param ciphers
#   Joined with `:` and written as `ciphers`
#
# @param ciphersuites
#   Joined with `:` and written as `ciphersuites`
#
# @param curve
#   Written as `curve`. Cannot be combined with `curves`.
#
# @param curves
#   Joined with `:` and written as `curves`. Cannot be combined with `curve`.
#
# @param openssl_version
#   The node's OpenSSL library version (the `stunnel_openssl_version` fact).
#   When it is below 3.5, an ML-KEM group in `curve` or `curves` fails
#   compilation, because stunnel would refuse to start. When it is unknown,
#   the groups are not checked.
#
# @return [Array[String]]
#   The `key = value` lines to write
#
function stunnel::tls_settings(
  String[1]                         $name,
  Optional[Stunnel::SslVersion]     $ssl_version,
  Optional[Stunnel::SslVersion]     $ssl_version_min,
  Optional[Stunnel::SslVersion]     $ssl_version_max,
  Optional[Array[String]]           $ciphers,
  Optional[Array[String[1]]]        $ciphersuites,
  Optional[String]                  $curve,
  Optional[Array[String[1]]]        $curves,
  Optional[String]                  $openssl_version = undef,
) >> Array[String] {
  $_ciphers      = $ciphers.lest || { [] }
  $_ciphersuites = $ciphersuites.lest || { [] }
  $_curves       = $curves.lest || { [] }

  if $curve =~ NotUndef and !$_curves.empty {
    fail("stunnel: ${name}: set only one of 'curve' and 'curves'; stunnel treats them as the same option")
  }

  # stunnel treats sslVersion as setting both bounds, and the result of
  # combining it with sslVersionMin or sslVersionMax depends on line order.
  $_bounds = {
    'ssl_version_min' => $ssl_version_min,
    'ssl_version_max' => $ssl_version_max,
  }.filter |$key, $value| { $value =~ NotUndef }

  if $ssl_version =~ NotUndef and !$_bounds.empty {
    $_set = $_bounds.map |$key, $value| { "'${key}' (${value})" }.join(' and ')
    fail(join([
          "stunnel: ${name}: 'ssl_version' (${ssl_version}) cannot be combined with ${_set}.",
          "To allow a range of versions, remove 'ssl_version', including any global",
          "'stunnel::connection::ssl_version' or 'stunnel::instance::ssl_version' Hiera value.",
          "To allow only ${ssl_version}, remove ${_set}.",
    ], ' '))
  }

  $_rank = { 'TLSv1' => 1, 'TLSv1.1' => 2, 'TLSv1.2' => 3, 'TLSv1.3' => 4 }
  $_min_rank = $_rank[$ssl_version_min]
  $_max_rank = $_rank[$ssl_version_max]

  if $_min_rank =~ Integer and $_max_rank =~ Integer and $_min_rank > $_max_rank {
    fail("stunnel: ${name}: 'ssl_version_min' (${ssl_version_min}) is higher than 'ssl_version_max' (${ssl_version_max})")
  }

  # ML-KEM groups (pure and hybrid) were added in OpenSSL 3.5. An older
  # OpenSSL rejects the whole list and stunnel fails to start, in client and
  # server mode alike.
  $_groups    = $curve ? { Undef => $_curves, default => [$curve] }
  $_pq_groups = $_groups.filter |$group| { $group =~ /(?i:mlkem)/ }

  if $openssl_version =~ String[1] and !$_pq_groups.empty and versioncmp($openssl_version, '3.5') < 0 {
    fail(join([
          "stunnel: ${name}: ${_pq_groups.join(', ')} needs OpenSSL 3.5 or later, but this node has",
          "OpenSSL ${openssl_version} and stunnel would fail to start. Leave it out of 'curves' (or 'curve')",
          'for this node, for example in an OS-specific Hiera layer.',
    ], ' '))
  }

  $_lines = {
    'ciphers'       => $_ciphers.join(':'),
    'ciphersuites'  => $_ciphersuites.join(':'),
    'curve'         => $curve,
    'curves'        => $_curves.join(':'),
    'sslVersion'    => $ssl_version,
    'sslVersionMin' => $ssl_version_min,
    'sslVersionMax' => $ssl_version_max,
  }

  $_lines.filter |$key, $value| { $value =~ String[1] }.map |$key, $value| { "${key} = ${value}" }
}
