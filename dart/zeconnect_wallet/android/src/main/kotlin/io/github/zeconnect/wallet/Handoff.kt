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

    private const val OFFER_PREFIX = "zeconnect1:"
    private val BASE64URL = Regex("^[A-Za-z0-9_-]+$")

    /**
     * Whether [extra] has the shape of an offer text, as Dart's
     * `checkOfferText` reads it: 181..=955 characters, [OFFER_PREFIX] then
     * base64url without padding of a length base64url can have.
     */
    fun isOffer(extra: String?): Boolean {
        if (extra == null || extra.length !in 181..955 || !extra.startsWith(OFFER_PREFIX)) return false
        val body = extra.substring(OFFER_PREFIX.length)
        return BASE64URL.matches(body) && body.length % 4 != 1
    }

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    /**
     * The expiry the offer text [extra] carries (§2), unix seconds: the u64
     * after the version byte, the psk and the commit. Null when [extra] is not
     * an offer text or the value does not fit 63 bits, which the core refuses
     * as too far ahead. An offer is expired once the clock is past it, as the
     * core decides; Dart's `offerExpiry` reads the same bytes.
     */
    fun offerExpiry(extra: String?): Long? {
        if (extra == null || !isOffer(extra)) return null
        val body = extra.substring(OFFER_PREFIX.length)
        var expiry = 0L
        for (i in 65 until 73) {
            // byte i is 8 bits at offset 0, 2 or 4 of the 12 two characters hold
            val c = i * 8 / 6
            val v = (ALPHABET.indexOf(body[c]) shl 6) or ALPHABET.indexOf(body[c + 1])
            expiry = (expiry shl 8) or ((v shr (4 - i * 8 % 6)) and 0xff).toLong()
        }
        return if (expiry < 0) null else expiry
    }
}

/**
 * One PAIR intent's (extra, launching package), held until Dart has said it
 * is ready, then handed to it. Memory only: the offer is a pairing secret.
 * Used on the main thread. As Dart's `heldHandoff` (CONNECT §2.2): a second
 * offer while an offer is held makes both [CONCURRENT]; a wake or an extra
 * that is no offer does not replace a held offer or [CONCURRENT]; anything
 * else replaces what is held.
 */
internal class PairInbox {
    private var pending: Map<String, String?>? = null
    private var sink: ((Map<String, String?>) -> Unit)? = null

    /**
     * Delivers or holds one intent. A held offer past its expiry at [now],
     * unix seconds, has ended its pairing (§2.2), and the next intent
     * replaces it, as Dart's `heldHandoff` does.
     */
    fun put(extra: String?, from: String?, now: Long = System.currentTimeMillis() / 1000) {
        val p = mapOf("extra" to extra, "from" to from)
        val s = sink
        if (s != null) {
            s(p)
            return
        }
        val stale = pending?.get("extra")?.let(Handoff::offerExpiry)
        if (stale != null && now > stale) pending = null
        val held = pending
        val offerHeld = held != null && (held === CONCURRENT || Handoff.isOffer(held["extra"]))
        pending = when {
            !offerHeld -> p
            // the same offer from the same package, handed over twice
            held != null && held !== CONCURRENT && held["extra"] == extra && held["from"] == from -> held
            Handoff.isOffer(extra) -> CONCURRENT
            else -> held
        }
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

        /** Two offers arrived before Dart was ready; Dart refuses both. */
        val CONCURRENT: Map<String, String?> = mapOf("extra" to null, "from" to null, "concurrent" to "true")
    }
}
