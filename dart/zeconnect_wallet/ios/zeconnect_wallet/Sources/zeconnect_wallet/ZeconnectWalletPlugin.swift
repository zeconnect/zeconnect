import Flutter
import UIKit

/// Channel `zeconnect_wallet/handoff`. `openUniversalLink` (url) opens an
/// https link only as a Universal Link (CONNECT §2.2) and answers whether
/// an app took it; iOS never hands it to a browser.
public class ZeconnectWalletPlugin: NSObject, FlutterPlugin {
  public static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(
      name: "zeconnect_wallet/handoff", binaryMessenger: registrar.messenger())
    registrar.addMethodCallDelegate(ZeconnectWalletPlugin(), channel: channel)
  }

  public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard call.method == "openUniversalLink" else {
      result(FlutterMethodNotImplemented)
      return
    }
    guard let args = call.arguments as? [String: Any],
      let text = args["url"] as? String,
      let url = URL(string: text),
      url.scheme == "https"
    else {
      result(FlutterError(code: "bad_args", message: "an https url is required", details: nil))
      return
    }
    UIApplication.shared.open(url, options: [.universalLinksOnly: true]) { opened in
      result(opened)
    }
  }
}
