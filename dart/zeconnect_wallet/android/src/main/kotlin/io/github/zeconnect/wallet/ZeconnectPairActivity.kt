package io.github.zeconnect.wallet

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle

/**
 * The exported entry for zeconnect same-device pairing (CONNECT §2.1). It
 * starts in the sending app's task, takes only the `zeconnect.extra.OFFER`
 * String and, on Android 14 and later, the package that started it when
 * that app shared its identity (§2.2), puts them in [PairInbox.shared], brings
 * the wallet's own task to the front and finishes. Nothing of the incoming
 * intent is passed on in another intent, so no other entry point of the
 * wallet can be handed a forged launching package.
 */
class ZeconnectPairActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val i = intent
        if (savedInstanceState == null && i != null && i.action == Handoff.ACTION_PAIR &&
            (i.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) == 0
        ) {
            val extra = Handoff.offerExtra { i.getStringExtra(Handoff.EXTRA_OFFER) }
            val from = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                launchedFromPackage?.takeIf { it != packageName }
            } else {
                null
            }
            PairInbox.shared.put(extra, from)
            packageManager.getLaunchIntentForPackage(packageName)?.let {
                startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP))
            }
        }
        finish()
    }
}
