# ZeconnectFfi.xcframework for the iOS and macOS podspecs, so that an app gets
# the library by depending on the package.
#
# By default: zeconnect-native-<ios|macos>-<version>.zip of the GitHub release
# `zeconnect_wallet-v<version>` (<version> is pubspec.yaml's), accepted only
# when its SHA-256 is the one ../native/SHA256SUMS pins, and kept in
# ~/Library/Caches/zeconnect-native/<sha256>/. ZECONNECT_NATIVE_BASE_URL
# fetches the same pinned archive from another location. ZECONNECT_NATIVE_DIR
# takes <dir>/ZeconnectFfi.xcframework, or for macOS
# <dir>/macos/ZeconnectFfi.xcframework, instead (no download, no hash), as
# `ffi/tools/build-native.sh release` stages it.
#
# The framework is unpacked into <ios|macos>/native/ on every `pod install`, from the
# verified archive or the local directory.

require 'digest'
require 'fileutils'

module ZeconnectNative
  FRAMEWORK = 'ZeconnectFfi.xcframework'
  RELEASES = 'https://github.com/zeconnect/zeconnect/releases/download'

  # Unpacks PLATFORM's framework into DIR/native and returns its path relative
  # to DIR, the podspec's directory. Raises when the archive cannot be fetched or its hash is not
  # the pinned one.
  def self.prepare(dir, platform = 'ios')
    pkg = File.expand_path('..', dir)
    dest = File.join(dir, 'native')
    local = ENV.fetch('ZECONNECT_NATIVE_DIR', '')
    unless local.empty?
      local = File.join(local, 'macos') if platform == 'macos'
      src = File.join(local, FRAMEWORK)
      unless File.file?(File.join(src, 'Info.plist'))
        raise "zeconnect_wallet: ZECONNECT_NATIVE_DIR: #{local} holds no #{FRAMEWORK}"
      end
      install(dest) { |tmp| FileUtils.cp_r(src, tmp) }
      return "native/#{FRAMEWORK}"
    end

    version = File.read(File.join(pkg, 'pubspec.yaml'))[/^version:\s*([0-9A-Za-z.+-]+)/, 1]
    raise 'zeconnect_wallet: no version in pubspec.yaml' unless version

    name = "zeconnect-native-#{platform}-#{version}.zip"
    pins = File.join(pkg, 'native', 'SHA256SUMS')
    unless File.file?(pins)
      raise "zeconnect_wallet: missing #{pins}, which pins the native libraries' SHA-256"
    end
    want = File.readlines(pins)
                .map { |l| l.strip.match(/\A([0-9a-f]{64}) [ *](\S+)\z/) }
                .compact.find { |m| m[2] == name }&.[](1)
    unless want
      raise "zeconnect_wallet: no SHA-256 for #{name} in #{pins}: this version has no #{platform} library " \
            'to download. Build it from source (REFERENCE.md) and set ZECONNECT_NATIVE_DIR.'
    end

    base = ENV.fetch('ZECONNECT_NATIVE_BASE_URL', '')
    base = "#{RELEASES}/zeconnect_wallet-v#{version}" if base.empty?
    url = "#{base.chomp('/')}/#{name}"
    zip = fetch(url, name, want, pins)
    install(dest) do |tmp|
      system('/usr/bin/ditto', '-x', '-k', zip, tmp) or raise "zeconnect_wallet: cannot unpack #{zip}"
    end
    "native/#{FRAMEWORK}"
  end

  def self.fetch(url, name, want, pins)
    cached = File.join(Dir.home, 'Library', 'Caches', 'zeconnect-native', want, name)
    return cached if File.file?(cached) && Digest::SHA256.file(cached).hexdigest == want

    FileUtils.mkdir_p(File.dirname(cached))
    part = "#{cached}.#{Process.pid}.part"
    begin
      unless system('curl', '-fsSL', '--retry', '3', '--connect-timeout', '30', '-o', part, url)
        raise "zeconnect_wallet: cannot download #{url}"
      end
      got = Digest::SHA256.file(part).hexdigest
      if got != want
        raise "zeconnect_wallet: SHA-256 mismatch for #{name} from #{url}: expected #{want} " \
              "(#{pins}), got #{got}; the archive is refused"
      end
      File.rename(part, cached)
    ensure
      FileUtils.rm_f(part)
    end
    cached
  end

  # Fills a fresh directory beside DEST, checks that it holds the framework,
  # then puts it in DEST's place.
  def self.install(dest)
    tmp = "#{dest}.#{Process.pid}.tmp"
    FileUtils.rm_rf(tmp)
    FileUtils.mkdir_p(tmp)
    yield tmp
    unless File.file?(File.join(tmp, FRAMEWORK, 'Info.plist'))
      raise "zeconnect_wallet: no #{FRAMEWORK} in what was unpacked"
    end
    FileUtils.rm_rf(dest)
    File.rename(tmp, dest)
  ensure
    FileUtils.rm_rf(tmp)
  end
end
