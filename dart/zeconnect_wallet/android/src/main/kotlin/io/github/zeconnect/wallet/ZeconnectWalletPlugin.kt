package io.github.zeconnect.wallet

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * Channel `zeconnect_wallet/handoff`. To Dart: `onPair` with `extra` and
 * `from` for each PAIR intent, once Dart has called `ready`. From Dart:
 * `returnTo` (package, text) starts the explicit intent
 * `zeconnect.action.RETURN` with the text in `zeconnect.extra.RETURN` and
 * answers whether an activity took it; `appLabel` (package) answers the
 * package's label or null.
 */
class ZeconnectWalletPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, ActivityAware {
    private var channel: MethodChannel? = null
    private var context: Context? = null
    private var activity: Activity? = null
    private val sink: (Map<String, String?>) -> Unit = { channel?.invokeMethod("onPair", it) }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        channel = MethodChannel(binding.binaryMessenger, CHANNEL).also { it.setMethodCallHandler(this) }
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        PairInbox.shared.detach(sink)
        channel?.setMethodCallHandler(null)
        channel = null
        context = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "ready" -> {
                PairInbox.shared.attach(sink)
                result.success(null)
            }
            "returnTo" -> {
                val pkg = call.argument<String>("package")
                val text = call.argument<String>("text")
                if (pkg.isNullOrEmpty() || !Handoff.isDeliverable(text)) {
                    result.error("bad_args", "a package and a return or wake text are required", null)
                } else {
                    result.success(returnTo(pkg, text!!))
                }
            }
            "appLabel" -> result.success(call.argument<String>("package")?.let { label(it) })
            else -> result.notImplemented()
        }
    }

    /** Whether an activity of [pkg] took the return intent carrying [text]. */
    private fun returnTo(pkg: String, text: String): Boolean {
        val a = activity
        val ctx = a ?: context ?: return false
        val intent = Intent(Handoff.ACTION_RETURN).setPackage(pkg).putExtra(Handoff.EXTRA_RETURN, text)
        if (a == null) intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (intent.resolveActivity(ctx.packageManager) == null) return false
        return try {
            ctx.startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }

    /** [pkg]'s label, or null when it is not visible to this app. */
    private fun label(pkg: String): String? = try {
        val pm = context?.packageManager ?: return null
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
    } catch (_: PackageManager.NameNotFoundException) {
        null
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivityForConfigChanges() {
        activity = null
    }

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) {
        activity = binding.activity
    }

    override fun onDetachedFromActivity() {
        activity = null
    }

    private companion object {
        const val CHANNEL = "zeconnect_wallet/handoff"
    }
}
