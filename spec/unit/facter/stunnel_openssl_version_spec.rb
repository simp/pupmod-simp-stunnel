require 'spec_helper'

describe 'stunnel_openssl_version' do
  before(:each) do
    Facter.clear
    allow(Facter.fact(:kernel)).to receive(:value).and_return('Linux')
    allow(Facter.fact(:osfamily)).to receive(:value).and_return('RedHat')
    allow(Facter::Core::Execution).to receive(:which).and_call_original
    allow(Facter::Core::Execution).to receive(:which).with('rpm').and_return('/usr/bin/rpm')
  end

  after(:each) { Facter.clear }

  def rpm_returns(output)
    allow(Facter::Core::Execution).to receive(:execute)
      .with("rpm -q --queryformat '%{VERSION}' openssl-libs", on_fail: nil)
      .and_return(output)
  end

  it 'returns the openssl-libs version' do
    rpm_returns('3.5.10')
    expect(Facter.fact(:stunnel_openssl_version).value).to eq('3.5.10')
  end

  it 'returns an EL8 style version' do
    rpm_returns("1.1.1k\n")
    expect(Facter.fact(:stunnel_openssl_version).value).to eq('1.1.1k')
  end

  it 'is nil when openssl-libs is not installed' do
    rpm_returns('package openssl-libs is not installed')
    expect(Facter.fact(:stunnel_openssl_version).value).to be_nil
  end

  it 'is nil when rpm fails' do
    rpm_returns(nil)
    expect(Facter.fact(:stunnel_openssl_version).value).to be_nil
  end
end
