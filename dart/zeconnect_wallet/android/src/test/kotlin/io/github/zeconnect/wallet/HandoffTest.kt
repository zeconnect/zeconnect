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

    @Test
    fun inbox_holds_the_newest_until_ready_then_delivers_at_once() {
        val inbox = PairInbox()
        val got = mutableListOf<Map<String, String?>>()
        val sink: (Map<String, String?>) -> Unit = { got.add(it) }
        inbox.put("first", "a.app")
        inbox.put("second", null)
        assertTrue(got.isEmpty())
        inbox.attach(sink)
        assertEquals(listOf(mapOf("extra" to "second", "from" to null)), got)
        inbox.detach(sink)
        inbox.attach(sink)
        assertEquals(1, got.size, "a held intent is delivered once")
        inbox.put("third", "b.app")
        assertEquals(mapOf("extra" to "third", "from" to "b.app"), got.last())
        assertEquals(2, got.size)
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
