[![License](https://img.shields.io/:license-apache-blue.svg)](http://www.apache.org/licenses/LICENSE-2.0.html)
[![CII Best Practices](https://bestpractices.coreinfrastructure.org/projects/73/badge)](https://bestpractices.coreinfrastructure.org/projects/73)
[![Puppet Forge](https://img.shields.io/puppetforge/v/simp/stunnel.svg)](https://forge.puppetlabs.com/simp/stunnel)
[![Puppet Forge Downloads](https://img.shields.io/puppetforge/dt/simp/stunnel.svg)](https://forge.puppetlabs.com/simp/stunnel)
[![Build Status](https://travis-ci.org/simp/pupmod-simp-stunnel.svg)](https://travis-ci.org/simp/pupmod-simp-stunnel)

#### Table of Contents

1. [Overview](#this-is-a-simp-module)
2. [Module Description - A Puppet module for managing stunnel](#module-description)
3. [Setup - The basics of getting started with pupmod-simp-stunnel](#setup)
    * [What pupmod-simp-stunnel affects](#what-simp-stunnel-affects)
    * [Setup requirements](#setup-requirements)
    * [Beginning with stunnel](#beginning-with-stunnel)
4. [Usage - Configuration options and additional functionality](#usage)
5. [Reference - An under-the-hood peek at what the module is doing and how](#reference)
5. [Limitations - OS compatibility, etc.](#limitations)
6. [Development - Guide for contributing to the module](#development)

## This is a SIMP module

This module is a component of the [System Integrity Management Platform](https://simp-project.com),
a compliance-management framework built on Puppet.

If you find any issues, they can be submitted to our
[JIRA](https://simp-project.atlassian.net/).

Please read our [Contribution Guide](https://simp.readthedocs.io/en/stable/contributors_guide/index.html).

This module is optimally designed for use within a larger SIMP ecosystem, but it
can be used independently:

* When included within the SIMP ecosystem, security compliance settings will be
  managed from the Puppet server.

* All SIMP-managed security subsystems are disabled by default and must be
  explicitly opted into by administrators.  Please review
  [simp/simp_options](https://github.com/simp/pupmod-simp-simp_options) for
  details.

## Module Description

This module sets up [stunnel](https://www.stunnel.org/index.html) and allows
the creation of stunnel connections for services.

**IMPORTANT**

| Please use the ``stunnel::connection`` define instead of including the
| ``stunnel`` class directly.
|
| The main ``stunnel`` class is deprecated and will be removed in a future release.
|
| The main ``stunnel`` class manages the **global** stunnel configuration and
| this was deemed to be too risky for use across services that are not related.


## Breaking changes in 11.0.0

`stunnel::connection` and `stunnel::instance` no longer write `ciphers =
HIGH:-SSLv2` or `sslVersion = TLSv1.2` by default. With neither set, stunnel
uses the TLS versions and ciphers allowed by the system crypto policy
(`update-crypto-policies`), and can negotiate TLS 1.3. Peers on earlier
versions of this module still connect: both sides allow TLS 1.2 with ECDHE and
AES-GCM.

To keep the previous behavior, set:

```yaml
stunnel::connection::openssl_cipher_suite: ['HIGH', '-SSLv2']
stunnel::connection::ssl_version: 'TLSv1.2'
stunnel::instance::openssl_cipher_suite: ['HIGH', '-SSLv2']
stunnel::instance::ssl_version: 'TLSv1.2'
```

`ssl_version` no longer accepts `SSLv2` or `SSLv3`.

The deprecated `stunnel::haveged` and `stunnel::instance::haveged` parameters
have been removed. Remove any settings of them before upgrading. To keep an
entropy daemon managed, include `haveged` yourself, or switch to `rngd`.
`stunnel::rngd` and `stunnel::instance::rngd` only include the `rngd` class,
which by default just installs `rng-tools`, so running the daemon also needs:

```yaml
stunnel::rngd: true
rngd::service_ensure: running
rngd::service_enable: true
```

Upgrading does not remove `haveged` from nodes where it is installed: it keeps
running, but is no longer managed by this module. `stunnel::instance` used to
include `haveged` by default whenever `simp/haveged` was installed, so check
nodes that relied on that.

This release also declares the `puppet/systemd` dependency, which both defines
need. It was previously only installed alongside `simp/haveged`.

## TLS versions, cipher suites and groups

Both defines take these TLS parameters. Each is written only when it is set.

| Parameter | stunnel option |
|---|---|
| `ssl_version` | `sslVersion` (cannot be combined with the next two) |
| `ssl_version_min` | `sslVersionMin` |
| `ssl_version_max` | `sslVersionMax` |
| `openssl_cipher_suite` | `ciphers` (TLS 1.2 and below) |
| `ciphersuites` | `ciphersuites` (TLS 1.3) |
| `curves` | `curves` |
| `curve` | `curve` (a single name; cannot be combined with `curves`) |

To offer a post-quantum hybrid key exchange on a server tunnel without
locking out clients that don't support it, list the hybrid group first
and classic groups after it. ML-KEM groups need OpenSSL 3.5 or later, and
compilation fails on a node with an older OpenSSL (such as EL8), so set
this in a Hiera layer that only applies to nodes that have it:

```yaml
stunnel::instance::ssl_version_min: 'TLSv1.2'
stunnel::instance::curves:
  - 'X25519MLKEM768'
  - 'X25519'
  - 'P-256'
```

On FIPS hosts, use `SecP256r1MLKEM768` in place of `X25519MLKEM768`.

Setting `ssl_version` together with `ssl_version_min` or `ssl_version_max`
fails compilation, because `ssl_version` allows exactly one version. This
includes a global `ssl_version` Hiera value combined with a per-tunnel
`ssl_version_min`: remove the global value to allow a range.

## Breaking changes in 10.0.0

The `tcpwrappers` parameter of `stunnel::connection` and `stunnel::instance` has
been removed, along with the dependency on the archived `simp/tcpwrappers`
module. Remove any settings of those parameters before upgrading. Entries that
earlier versions added to `/etc/hosts.allow` are not removed.

## Entropy: `rngd` replaces `haveged`

`stunnel::rngd` (and `stunnel::instance::rngd`) include
[`simp/rngd`](https://github.com/simp/pupmod-simp-rngd) and default to `false`.
By default `rngd` only installs `rng-tools`; set `rngd::service_ensure` and
`rngd::service_enable` to run the daemon.

`stunnel::haveged` and `stunnel::instance::haveged` were removed in 11.0.0,
along with the optional `simp/haveged` dependency, and `simp_options::haveged`
no longer has any effect on this module. See "Breaking changes in 11.0.0".

## Setup

### What simp stunnel affects

*simp::stunnel* will manage:

* The latest version of stunnel
* Ensure the service is running
* Stunnel configuration files and daemons for each of your services
* A stunnel chroot directory for each of your services
* If ``$firewall`` is set to ``true``, will manage the
  [simp/iptables](https://github.com/simp/pupmod-simp-iptables) firewall
  settings required for stunnel.

### Setup Requirements

There are no special requirements for using this module.

### Beginning with stunnel

You can set up stunnel for a particular service using the following code:

```ruby
stunnel::instance { 'service_name':
  accept => 873,
  connect => ['1.2.3.4:8730']
}
```

This will create ``/etc/stunnel/stunnel_service_name.conf`` and spawn a system
service ``stunnel_service_name``.


## Usage

### I want to add a connection **to** the stunnel server

```ruby
stunnel::instance { 'my_service':
  connect => ['stunnel.server.int:8730'],
  accept  => '127.0.0.1:873'
}
```

### I want to build a connection **on** the stunnel server

```ruby
stunnel::connection { 'my_service':
  client  => false,
  connect => [873],
  accept  => 8730
}
```

## Reference

Please see [REFERENCE.md](./REFERENCE.md) for a full reference.

## Limitations

This module is only designed to work in RHEL or CentOS 6 and 7. Any other
operating systems have not been tested and results cannot be guaranteed.

# Development

Please read our [Contribution Guide](https://simp.readthedocs.io/en/stable/contributors_guide/index.html).

Visit the [project homepage](https://simp-project.com) and look at our issues on
[JIRA](https://simp-project.atlassian.net/).
