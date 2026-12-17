package io.github.zeconnect.wallet

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

internal class HandoffTest {
    private val ret = "zeconnect1r:" + "A".repeat(43)

    @Test
    fun deliverable_takes_a_return_text_and_the_wake_only() {
        assertTrue(Handoff.isDeliverable(ret))
        assertTrue(Handoff.isDeliverable("zeconnect1w"))
        assertFalse(Handoff.isDeliverable(null))
        assertFalse(Handoff.isDeliverable(""))
        assertFalse(Handoff.isDeliverable("zeconnect1r:" + "A".repeat(42)))
        assertFalse(Handoff.isDeliverable("zeconnect1r:" + "A".repeat(44)))
        assertFalse(Handoff.isDeliverable("zeconnect1r:" + "A".repeat(42) + "="))
        assertFalse(Handoff.isDeliverable("zeconnect1:" + "A".repeat(43)))
        assertFalse(Handoff.isDeliverable("zeconnect1w "))
        assertFalse(Handoff.isDeliverable("$ret\n"))
    }

    @Test
    fun offer_extra_is_bounded_and_unreadable_extras_read_as_absent() {
        val longest = "x".repeat(Handoff.MAX_EXTRA_CHARS)
        assertEquals(longest, Handoff.offerExtra { longest })
        assertNull(Handoff.offerExtra { longest + "x" })
        assertNull(Handoff.offerExtra { null })
        assertNull(Handoff.offerExtra { throw RuntimeException("BadParcelableException") })
        assertEquals("zeconnect1:AA", Handoff.offerExtra { "zeconnect1:AA" })
    }

    /** An offer text of 127 bytes, each [fill], whose expiry (§2) is [expiry]. */
    private fun offerUntil(expiry: Long, fill: Int = 0): String {
        val b = IntArray(127) { fill }
        b[0] = 1
        for (i in 0 until 8) b[65 + i] = ((expiry shr (56 - 8 * i)) and 0xff).toInt()
        val a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        val out = StringBuilder("zeconnect1:")
        var acc = 0
        var bits = 0
        for (x in b) {
            acc = (acc shl 8) or x
            bits += 8
            while (bits >= 6) {
                bits -= 6
                out.append(a[(acc shr bits) and 63])
            }
        }
        if (bits > 0) out.append(a[(acc shl (6 - bits)) and 63])
        return out.toString()
    }

    // Never past their expiry while these run.
    private val offer = offerUntil(Long.MAX_VALUE)
    private val offer2 = offerUntil(Long.MAX_VALUE, fill = 9)

    @Test
    fun offer_expiry_is_read_as_dart_reads_it() {
        assertEquals(1000L, Handoff.offerExpiry(offerUntil(1000)))
        assertEquals(Long.MAX_VALUE, Handoff.offerExpiry(offer))
        assertEquals(0x0102030405060708L, Handoff.offerExpiry(offerUntil(0x0102030405060708L, fill = 0xff)))
        assertNull(Handoff.offerExpiry(offerUntil(-1)), "over 63 bits")
        assertNull(Handoff.offerExpiry("zeconnect1:AA"), "not an offer text")
        assertNull(Handoff.offerExpiry(null))
    }

    @Test
    fun inbox_replaces_a_held_offer_past_its_expiry() {
        for ((now, want) in listOf(1001L to "next", 1000L to "concurrent", 999L to "concurrent")) {
            val inbox = PairInbox()
            val got = mutableListOf<Map<String, String?>>()
            inbox.put(offerUntil(1000), "stale.app", now)
            inbox.put(offer2, "fresh.app", now)
            inbox.attach { got.add(it) }
            if (want == "next") {
                assertEquals(listOf(mapOf<String, String?>("extra" to offer2, "from" to "fresh.app")), got, "now $now")
            } else {
                assertEquals(listOf(PairInbox.CONCURRENT), got, "now $now")
            }
        }
        // a wake after an expired offer is what waits
        val inbox = PairInbox()
        val got = mutableListOf<Map<String, String?>>()
        inbox.put(offerUntil(1000), "stale.app", 2000)
        inbox.put("zeconnect1w", "a.app", 2000)
        inbox.attach { got.add(it) }
        assertEquals(listOf(mapOf<String, String?>("extra" to "zeconnect1w", "from" to "a.app")), got)
    }

    @Test
    fun offer_shape_follows_dart_check_offer_text() {
        assertTrue(Handoff.isOffer(offer))
        assertTrue(Handoff.isOffer("zeconnect1:" + "A".repeat(944)))
        assertFalse(Handoff.isOffer("zeconnect1:" + "A".repeat(169)))
        assertFalse(Handoff.isOffer("zeconnect1:" + "A".repeat(945)))
        assertFalse(Handoff.isOffer("zeconnect1:" + "A".repeat(169) + "="))
        assertFalse(Handoff.isOffer("zeconnect2:" + "A".repeat(170)))
        assertFalse(Handoff.isOffer("zeconnect1:" + "A".repeat(173)), "a length base64url cannot have")
        assertFalse(Handoff.isOffer("zeconnect1w"))
        assertFalse(Handoff.isOffer(null))
    }

    @Test
    fun inbox_holds_one_until_ready_then_delivers_at_once() {
        val inbox = PairInbox()
        val got = mutableListOf<Map<String, String?>>()
        val sink: (Map<String, String?>) -> Unit = { got.add(it) }
        inbox.put("first", "a.app")
        inbox.put(offer, null)
        assertTrue(got.isEmpty())
        inbox.attach(sink)
        assertEquals(listOf(mapOf<String, String?>("extra" to offer, "from" to null)), got)
        inbox.detach(sink)
        inbox.attach(sink)
        assertEquals(1, got.size, "a held intent is delivered once")
        inbox.put("third", "b.app")
        assertEquals(mapOf("extra" to "third", "from" to "b.app"), got.last())
        assertEquals(2, got.size)
    }

    @Test
    fun two_offers_before_ready_are_held_as_one_refusal_of_both() {
        for (between in listOf(null, "zeconnect1w", "not an offer")) {
            val inbox = PairInbox()
            val got = mutableListOf<Map<String, String?>>()
            inbox.put(offer, "a.app")
            if (between != null) inbox.put(between, "c.app")
            inbox.put(offer2, "b.app")
            inbox.put(offer, "d.app")
            inbox.attach { got.add(it) }
            assertEquals(listOf(PairInbox.CONCURRENT), got, "between: $between")
            assertEquals("true", got.single()["concurrent"])
        }
    }

    @Test
    fun the_same_offer_from_one_package_twice_is_held_once() {
        for ((second, from2, one) in listOf(
            Triple(offer, "a.app", true),
            Triple(offer2, "a.app", false),
            Triple(offer, "b.app", false),
            Triple(offer, null, false),
        )) {
            val inbox = PairInbox()
            val got = mutableListOf<Map<String, String?>>()
            inbox.put(offer, "a.app")
            inbox.put(second, from2)
            inbox.attach { got.add(it) }
            if (one) {
                assertEquals(listOf<Map<String, String?>>(mapOf("extra" to offer, "from" to "a.app")), got)
            } else {
                assertEquals(listOf(PairInbox.CONCURRENT), got, "$from2")
            }
        }
        val inbox = PairInbox()
        val got = mutableListOf<Map<String, String?>>()
        inbox.put(offer, null)
        inbox.put(offer, null)
        inbox.attach { got.add(it) }
        assertEquals(listOf<Map<String, String?>>(mapOf("extra" to offer, "from" to null)), got)
    }

    @Test
    fun a_held_offer_is_not_replaced_by_a_wake_or_a_non_offer() {
        for (later in listOf("zeconnect1w", "not an offer", null)) {
            val inbox = PairInbox()
            val got = mutableListOf<Map<String, String?>>()
            inbox.put(offer, "a.app")
            inbox.put(later, "c.app")
            inbox.attach { got.add(it) }
            assertEquals(listOf<Map<String, String?>>(mapOf("extra" to offer, "from" to "a.app")), got, "later: $later")
        }
    }

    @Test
    fun offers_after_ready_go_to_dart_one_by_one() {
        val inbox = PairInbox()
        val got = mutableListOf<Map<String, String?>>()
        inbox.attach { got.add(it) }
        inbox.put(offer, "a.app")
        inbox.put(offer2, "b.app")
        assertEquals(listOf("a.app", "b.app"), got.map { it["from"] })
    }

    @Test
    fun inbox_detach_holds_again_and_ignores_another_sink() {
        val inbox = PairInbox()
        val got = mutableListOf<Map<String, String?>>()
        val sink: (Map<String, String?>) -> Unit = { got.add(it) }
        val other: (Map<String, String?>) -> Unit = { got.add(mapOf("other" to null)) }
        inbox.attach(sink)
        inbox.detach(other)
        inbox.put("one", null)
        assertEquals(1, got.size)
        inbox.detach(sink)
        inbox.put("two", null)
        assertEquals(1, got.size)
        inbox.attach(sink)
        assertEquals(mapOf("extra" to "two", "from" to null), got.last())
    }
}
