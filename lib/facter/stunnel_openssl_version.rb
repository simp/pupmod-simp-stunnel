# frozen_string_literal: true

# The version of the OpenSSL library that stunnel links against, from the
# installed openssl-libs package (for example '1.1.1k' or '3.5.10').
#
# `stunnel::connection` and `stunnel::instance` use it to reject TLS groups
# that the library can't load. The fact is unset when the package isn't
# installed, and the check is then skipped.
Facter.add('stunnel_openssl_version') do
  confine kernel: 'Linux'
  confine osfamily: 'RedHat'
  confine { Facter::Core::Execution.which('rpm') }

  setcode do
    version = Facter::Core::Execution.execute(
      "rpm -q --queryformat '%{VERSION}' openssl-libs",
      on_fail: nil,
    )
    version = version&.strip
    (version && version =~ %r{\A\d+\.\d+}) ? version : nil
  end
end
