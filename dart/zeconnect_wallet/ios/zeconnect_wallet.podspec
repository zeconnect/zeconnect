Pod::Spec.new do |s|
  s.name             = 'zeconnect_wallet'
  s.version          = '0.1.0'
  s.summary          = 'Wallet side of zeconnect: same-device handoff.'
  s.description      = 'Opens an app\'s zeconnect return link as a Universal Link only (CONNECT §2.2).'
  s.homepage         = 'https://github.com/zeconnect/zeconnect'
  s.license          = { :type => 'Apache-2.0 OR MIT' }
  s.author           = { 'zeconnect' => 'https://github.com/zeconnect/zeconnect' }
  s.source           = { :path => '.' }
  s.source_files     = 'zeconnect_wallet/Sources/zeconnect_wallet/**/*.swift'
  s.resource_bundles = { 'zeconnect_wallet_privacy' => ['zeconnect_wallet/Sources/zeconnect_wallet/PrivacyInfo.xcprivacy'] }
  s.dependency 'Flutter'
  s.platform         = :ios, '15.0'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES', 'EXCLUDED_ARCHS[sdk=iphonesimulator*]' => 'i386' }
  s.swift_version    = '5.0'
end
