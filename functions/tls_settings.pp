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
#   Written as `sslVersion`. When set, `ssl_version_min` and `ssl_version_max`
#   are not written, since stunnel treats `sslVersion` as setting both.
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
) >> Array[String] {
  $_ciphers      = $ciphers.lest || { [] }
  $_ciphersuites = $ciphersuites.lest || { [] }
  $_curves       = $curves.lest || { [] }

  if $curve =~ NotUndef and !$_curves.empty {
    fail("stunnel: ${name}: set only one of 'curve' and 'curves'; stunnel treats them as the same option")
  }

  $_rank = { 'TLSv1' => 1, 'TLSv1.1' => 2, 'TLSv1.2' => 3, 'TLSv1.3' => 4 }
  $_min_rank = $_rank[$ssl_version_min]
  $_max_rank = $_rank[$ssl_version_max]

  if $ssl_version =~ Undef and $_min_rank =~ Integer and $_max_rank =~ Integer and $_min_rank > $_max_rank {
    fail("stunnel: ${name}: 'ssl_version_min' (${ssl_version_min}) is higher than 'ssl_version_max' (${ssl_version_max})")
  }

  # stunnel treats sslVersion as setting both bounds, and the result of
  # combining it with sslVersionMin or sslVersionMax depends on line order.
  if $ssl_version =~ Undef {
    $_min = $ssl_version_min
    $_max = $ssl_version_max
  }
  else {
    $_min = undef
    $_max = undef
  }

  $_lines = {
    'ciphers'       => $_ciphers.join(':'),
    'ciphersuites'  => $_ciphersuites.join(':'),
    'curve'         => $curve,
    'curves'        => $_curves.join(':'),
    'sslVersion'    => $ssl_version,
    'sslVersionMin' => $_min,
    'sslVersionMax' => $_max,
  }

  $_lines.filter |$key, $value| { $value =~ String[1] }.map |$key, $value| { "${key} = ${value}" }
}
