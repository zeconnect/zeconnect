require File.join(File.dirname(__FILE__), '..', 'ios', 'zeconnect_native')

Pod::Spec.new do |s|
  s.name             = 'zeconnect_wallet'
  s.version          = File.read(File.join(File.dirname(__FILE__), '..', 'pubspec.yaml'))[/^version:\s*([0-9A-Za-z.+-]+)/, 1]
  s.summary          = 'Wallet side of zeconnect: the zeconnect_ffi library.'
  s.description      = 'Vendors ZeconnectFfi.xcframework for macOS (../ios/zeconnect_native.rb).'
  s.homepage         = 'https://github.com/zeconnect/zeconnect'
  s.license          = { :type => 'Apache-2.0 OR MIT' }
  s.author           = { 'zeconnect' => 'https://github.com/zeconnect/zeconnect' }
  s.source           = { :path => '.' }
  s.source_files     = 'zeconnect_wallet/Sources/zeconnect_wallet/**/*.swift'
  # A dynamic framework, embedded in the app's Frameworks directory, where
  # lib/src/native.dart opens it.
  s.vendored_frameworks = ZeconnectNative.prepare(File.dirname(__FILE__), 'macos')
  s.dependency 'FlutterMacOS'
  s.platform         = :osx, '12.0'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.swift_version    = '5.0'
end
