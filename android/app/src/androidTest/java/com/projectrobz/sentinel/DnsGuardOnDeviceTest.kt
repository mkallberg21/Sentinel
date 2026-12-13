package com.projectrobz.sentinel

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress
import java.net.UnknownHostException

/** Link Guard in every app: the DNS-only VPN on the phone. */
@RunWith(AndroidJUnit4::class)
class DnsGuardOnDeviceTest {
    private val app get() = ApplicationProvider.getApplicationContext<SentinelApp>()

    private fun query(name: String): ByteArray {
        val q = java.io.ByteArrayOutputStream()
        q.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        for (p in name.split('.')) { q.write(p.length); q.write(p.toByteArray()) }
        q.write(byteArrayOf(0, 0, 1, 0, 1))
        val dns = q.toByteArray()
        val total = 28 + dns.size
        val ip = byteArrayOf(0x45, 0, (total shr 8).toByte(), total.toByte(), 0, 0, 0, 0, 64, 17, 0, 0,
            10, 111, 222.toByte(), 1, 10, 111, 222.toByte(), 2)
        val udp = byteArrayOf(0x9c.toByte(), 0x40, 0, 53, ((8 + dns.size) shr 8).toByte(), (8 + dns.size).toByte(), 0, 0)
        return ip + udp + dns
    }

    @Test
    fun aScamStoreLookupIsAnsweredNoSuchSiteAndOthersAreForwarded() {
        val pkt = query("yeti-clearance.shop")
        var forwarded = 0
        val reply = DnsGuardService.handle(pkt, { DnsGuardService.checkName(app, it) }, { forwarded++; null })
        assertNotNull("blocked lookups are answered here", reply)
        assertEquals(0, forwarded)
        val r = reply!!
        assertEquals(3, r[28 + 3].toInt() and 0x0f) // NXDOMAIN
        assertEquals(0x12, r[28].toInt()); assertEquals(0x34, r[29].toInt()) // same id
        assertEquals(2, r[15].toInt()) // from the DNS address
        assertEquals(53, ((r[20].toInt() and 0xff) shl 8) or (r[21].toInt() and 0xff)) // from port 53
        // an ordinary site is forwarded unchanged and the answer relayed
        val canned = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)
        val ok = DnsGuardService.handle(query("www.wikipedia.org"), { DnsGuardService.checkName(app, it) }, { forwarded++; canned })
        assertEquals(1, forwarded)
        assertTrue(ok!!.copyOfRange(28, ok.size).contentEquals(canned))
        assertNull(DnsGuardService.checkName(app, "www.wikipedia.org"))
    }

    @Test
    fun theVpnStopsAScamStoreForEveryApp() {
        // allow the VPN without the consent dialog (the instrumentation shell may do this)
        InstrumentationRegistry.getInstrumentation().uiAutomation
            .executeShellCommand("appops set ${app.packageName} ACTIVATE_VPN allow").close()
        Thread.sleep(500)
        assumeTrue("VPN permission not available here", DnsGuardService.prepare(app) == null)
        DnsGuardService.start(app)
        try {
            var waited = 0
            while (!DnsGuardService.active && waited < 50) { Thread.sleep(100); waited++ }
            assertTrue("Link Guard VPN started", DnsGuardService.active)
            // "active" is set when the tunnel is up; Android can take a moment longer to route
            // DNS through it, and the name fails to resolve either way (it does not exist), so
            // retry until the lookup is seen by Link Guard (F-16)
            var blocked = false
            for (attempt in 0 until 20) {
                Thread.sleep(500)
                blocked = try { InetAddress.getAllByName("yeti-clearance.shop"); false } catch (e: UnknownHostException) { true }
                if (DnsGuardService.lastBlocked != null) break
            }
            assertTrue("scam store not resolved", blocked)
            assertEquals("the lookup went through Link Guard and was stopped", "yeti-clearance.shop", DnsGuardService.lastBlocked)
            // ordinary sites still resolve through it (needs the emulator's network)
            val resolved = try { InetAddress.getAllByName("www.wikipedia.org").isNotEmpty() } catch (e: UnknownHostException) { false }
            assertTrue("ordinary lookups are forwarded", resolved)
        } finally {
            DnsGuardService.stop(app)
        }
    }
}
