package io.github.zeconnect.wallet

/** Names and text shapes of zeconnect same-device handoff (CONNECT §2.1, §2.2). */
internal object Handoff {
    const val ACTION_PAIR = "zeconnect.action.PAIR"
    const val EXTRA_OFFER = "zeconnect.extra.OFFER"
    const val ACTION_RETURN = "zeconnect.action.RETURN"
    const val EXTRA_RETURN = "zeconnect.extra.RETURN"

    /** The wake of §2.2. It carries nothing. */
    const val WAKE_TEXT = "zeconnect1w"

    /** `zeconnect1r:` and the base64url, without padding, of 32 bytes. */
    private val RETURN_TEXT = Regex("^zeconnect1r:[A-Za-z0-9_-]{43}$")

    /**
     * Longest extra held in memory. The offer text is at most 955
     * characters (§2); Dart refuses anything else, with a reason.
     */
    const val MAX_EXTRA_CHARS = 4096

    /** Whether [text] may be sent in [EXTRA_RETURN]: a return text or the wake. */
    fun isDeliverable(text: String?): Boolean =
        text != null && (text == WAKE_TEXT || RETURN_TEXT.matches(text))

    /**
     * The offer extra as [read] returns it, or null when it is absent, is not
     * a String, is longer than [MAX_EXTRA_CHARS], or cannot be read: an
     * intent whose extras hold a class this app cannot unparcel throws when
     * any extra is read.
     */
    fun offerExtra(read: () -> String?): String? = try {
        read()?.takeIf { it.length <= MAX_EXTRA_CHARS }
    } catch (_: RuntimeException) {
        null
    }
}

/**
 * The newest PAIR intent's (extra, launching package), held until Dart has
 * said it is ready, then handed to it. Memory only: the offer is a pairing
 * secret. Used on the main thread.
 */
internal class PairInbox {
    private var pending: Map<String, String?>? = null
    private var sink: ((Map<String, String?>) -> Unit)? = null

    fun put(extra: String?, from: String?) {
        val p = mapOf("extra" to extra, "from" to from)
        val s = sink
        if (s != null) s(p) else pending = p
    }

    /** Delivers to [s] from now on, starting with the one held, if any. */
    fun attach(s: (Map<String, String?>) -> Unit) {
        sink = s
        val p = pending ?: return
        pending = null
        s(p)
    }

    fun detach(s: (Map<String, String?>) -> Unit) {
        if (sink === s) sink = null
    }

    companion object {
        /** The process's one inbox, filled by [ZeconnectPairActivity]. */
        val shared = PairInbox()
    }
}
