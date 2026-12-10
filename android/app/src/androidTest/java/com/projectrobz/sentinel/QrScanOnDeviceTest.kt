package com.projectrobz.sentinel

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** Scanned QR codes go to the right check; a scam payment link is not opened. */
@RunWith(AndroidJUnit4::class)
class QrScanOnDeviceTest {
    @Test
    fun scannedCodesAreRouted() {
        assertEquals(QrScan.Kind.ENROLL, QrScan.classify(" sentinel://enroll?v=1&i=harbor-financial&k=00 "))
        assertEquals(QrScan.Kind.GUARDIAN, QrScan.classify("sentinel-guardian:abc"))
        assertEquals(QrScan.Kind.LINK, QrScan.classify("HTTPS://pay-parking.example/x"))
        assertEquals("https://www.harborfinancial.example", QrScan.link("www.harborfinancial.example"))
        assertEquals(QrScan.Kind.TEXT, QrScan.classify("Call us now"))
        assertEquals(QrScan.Kind.EMPTY, QrScan.classify(null))
    }

    @Test
    fun aScamStoreLinkFromAQrCodeIsFlagged() {
        val app = androidx.test.core.app.ApplicationProvider.getApplicationContext<SentinelApp>()
        // a brand lookalike store, as on a fake flyer or parcel sticker
        val r = ShopCheck.check(app, QrScan.link("https://yeti-clearance.shop/p"))
        assertTrue(r?.headline ?: "no result", r != null && r.level == "danger")
    }
}
