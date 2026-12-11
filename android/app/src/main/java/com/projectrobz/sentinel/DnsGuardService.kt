package com.projectrobz.sentinel

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/**
 * Link Guard for every app: a local VPN that carries only DNS. Nothing else goes through
 * it, and nothing leaves the phone that would not have left anyway: each lookup is checked
 * on the phone and, if allowed, sent to the network's own DNS server as before.
 *
 * A lookup for a scam store, a lookalike of a registry institution or a protected brand,
 * or a site on the reported list is answered "no such site" and the user gets a
 * notification naming the site and why. Everything else resolves normally.
 *
 * Limits: apps that use their own encrypted DNS (some browsers' secure DNS) are not
 * seen; a site reached by its IP address is not seen; only the site name is checked,
 * not the page.
 */
class DnsGuardService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    @Volatile private var running = false
    private val pool = Executors.newFixedThreadPool(4)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            stop()
            return START_NOT_STICKY
        }
        if (running) return START_STICKY
        val upstream = upstreamDns(this)
        val b = Builder()
            .setSession("Sentinel Link Guard")
            .addAddress(TUN_ADDR, 32)
            .addDnsServer(DNS_ADDR)
            .addRoute(DNS_ADDR, 32)
            .setBlocking(true)
        // Sentinel's own lookups go through it too; its forwarding sockets are protect()ed
        tun = b.establish() ?: return START_NOT_STICKY
        running = true
        active = true
        val app = SentinelApp.get(this)
        thread(name = "dns-guard") { loop(app, upstream) }
        return START_STICKY
    }

    private fun loop(app: SentinelApp, upstream: InetAddress) {
        val fd = tun ?: return
        val input = FileInputStream(fd.fileDescriptor)
        val output = FileOutputStream(fd.fileDescriptor)
        val buf = ByteArray(32767)
        while (running) {
            val n = try { input.read(buf) } catch (e: Exception) { break }
            if (n <= 0) continue
            val pkt = buf.copyOf(n)
            pool.execute {
                val reply = handle(pkt, { name -> verdict(app, name) }, { q -> forward(q, upstream) })
                if (reply != null) synchronized(output) { runCatching { output.write(reply) } }
            }
        }
    }

    private fun forward(query: ByteArray, upstream: InetAddress): ByteArray? = try {
        DatagramSocket().use { s ->
            protect(s)
            s.soTimeout = 4000
            s.send(DatagramPacket(query, query.size, upstream, 53))
            val r = DatagramPacket(ByteArray(4096), 4096)
            s.receive(r)
            r.data.copyOf(r.length)
        }
    } catch (e: Exception) {
        null
    }

    private fun verdict(app: SentinelApp, name: String): Blocked? {
        cache[name]?.let { return it.takeIf { b -> b.reason.isNotEmpty() } }
        val b = checkName(app, name)
        cache[name] = b ?: Blocked(name, "")
        if (b != null) {
            lastBlocked = b.name
            Notifier.blockedSite(this, b.name, b.reason)
            WeeklyReports.onLink(this, "stop")
        }
        return b
    }

    private fun stop() {
        running = false
        active = false
        runCatching { tun?.close() }
        tun = null
        stopSelf()
    }

    override fun onRevoke() = stop()
    override fun onDestroy() {
        stop()
        super.onDestroy()
    }

    data class Blocked(val name: String, val reason: String)

    companion object {
        const val TUN_ADDR = "10.111.222.1"
        const val DNS_ADDR = "10.111.222.2"
        const val STOP = "stop"
        @Volatile var active = false
            private set
        /** The last site name stopped (for the status line and tests). */
        @Volatile var lastBlocked: String? = null
            private set
        private val cache = ConcurrentHashMap<String, Blocked>()

        /** Ask Android for VPN permission; null when already granted. */
        fun prepare(c: Context): Intent? = VpnService.prepare(c)

        fun start(c: Context) { c.startService(Intent(c, DnsGuardService::class.java)) }
        fun stop(c: Context) { c.startService(Intent(c, DnsGuardService::class.java).setAction(STOP)) }

        /** The network's own DNS server (what the phone used before Link Guard). */
        fun upstreamDns(c: Context): InetAddress {
            val cm = c.getSystemService(ConnectivityManager::class.java)
            val lp = runCatching { cm?.getLinkProperties(cm.activeNetwork) }.getOrNull()
            return lp?.dnsServers?.firstOrNull { it is java.net.Inet4Address } ?: InetAddress.getByName("8.8.8.8")
        }

        /** Should this site name be stopped? Uses the same checks as Shop Check and Link Guard. */
        fun checkName(app: SentinelApp, name: String): Blocked? {
            val host = name.trimEnd('.').lowercase()
            if (host.isEmpty() || !host.contains('.')) return null
            return try {
                val o = org.json.JSONObject(app.engine.checkShop(org.json.JSONObject().put("url", "https://$host/").toString()))
                    .getJSONObject("verdict")
                if (o.optString("level") == "danger") {
                    val why = o.optJSONArray("why")?.let { a -> (0 until a.length()).joinToString("; ") { a.getString(it) } }
                    Blocked(host, o.optString("headline").ifEmpty { why ?: "Known scam site" })
                } else null
            } catch (e: Exception) {
                null
            }
        }

        /**
         * One IPv4 UDP packet from the tunnel. Returns the packet to write back, or null.
         * A DNS query for a blocked name is answered NXDOMAIN here; others are forwarded.
         */
        fun handle(pkt: ByteArray, blocked: (String) -> Blocked?, forward: (ByteArray) -> ByteArray?): ByteArray? {
            if (pkt.size < 28 || (pkt[0].toInt() shr 4) != 4 || pkt[9].toInt() != 17) return null
            val ihl = (pkt[0].toInt() and 0x0f) * 4
            if (pkt.size < ihl + 8 + 12) return null
            val dstPort = u16(pkt, ihl + 2)
            if (dstPort != 53) return null
            val dns = pkt.copyOfRange(ihl + 8, pkt.size)
            val name = queryName(dns) ?: return null
            val answer = if (blocked(name) != null) nxdomain(dns) else (forward(dns) ?: return null)
            return udpReply(pkt, ihl, answer)
        }

        fun queryName(dns: ByteArray): String? {
            if (dns.size < 12 || u16(dns, 4) < 1) return null
            val parts = mutableListOf<String>()
            var i = 12
            while (i < dns.size) {
                val len = dns[i].toInt() and 0xff
                if (len == 0) return parts.joinToString(".")
                if (len > 63 || i + 1 + len > dns.size) return null
                parts.add(String(dns, i + 1, len, Charsets.US_ASCII))
                i += 1 + len
            }
            return null
        }

        /** The query turned into a "no such name" answer (flags: response, RD, RA, rcode 3). */
        fun nxdomain(q: ByteArray): ByteArray {
            var end = 12
            while (end < q.size && q[end].toInt() != 0) end += 1 + (q[end].toInt() and 0xff)
            end = minOf(q.size, end + 5) // zero label, type, class
            val r = q.copyOf(end)
            r[2] = (0x80 or (q[2].toInt() and 0x01)).toByte()
            r[3] = 0x83.toByte()
            for (k in 6 until 12) r[k] = 0
            return r
        }

        private fun u16(b: ByteArray, o: Int) = ((b[o].toInt() and 0xff) shl 8) or (b[o + 1].toInt() and 0xff)

        private fun udpReply(req: ByteArray, ihl: Int, payload: ByteArray): ByteArray {
            val total = 20 + 8 + payload.size
            val p = ByteArray(total)
            p[0] = 0x45
            p[2] = (total shr 8).toByte(); p[3] = total.toByte()
            p[8] = 64; p[9] = 17
            System.arraycopy(req, 16, p, 12, 4) // source = the request's destination
            System.arraycopy(req, 12, p, 16, 4)
            val sum = checksum(p, 0, 20)
            p[10] = (sum shr 8).toByte(); p[11] = sum.toByte()
            System.arraycopy(req, ihl + 2, p, 20, 2) // ports swapped
            System.arraycopy(req, ihl, p, 22, 2)
            val ulen = 8 + payload.size
            p[24] = (ulen shr 8).toByte(); p[25] = ulen.toByte()
            System.arraycopy(payload, 0, p, 28, payload.size)
            // UDP checksum 0: allowed for IPv4
            return p
        }

        private fun checksum(b: ByteArray, off: Int, len: Int): Int {
            var s = 0L
            var i = off
            while (i < off + len) {
                s += u16(b, i)
                i += 2
            }
            while (s shr 16 != 0L) s = (s and 0xffff) + (s shr 16)
            return (s.inv() and 0xffff).toInt()
        }
    }
}
