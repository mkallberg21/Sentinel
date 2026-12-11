package com.projectrobz.sentinel

import android.Manifest
import android.content.pm.PackageManager
import android.util.Log
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnySibling
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isToggleable
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.core.content.ContextCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Google Play prominent disclosure: each feature that reads sensitive data shows Sentinel's
 * own explanation before Android's prompt, and backing out grants nothing.
 */
@RunWith(AndroidJUnit4::class)
class DisclosureOnDeviceTest {
    @get:Rule
    val ui = createAndroidComposeRule<MainActivity>()

    private fun granted(p: String) =
        ContextCompat.checkSelfPermission(ui.activity, p) == PackageManager.PERMISSION_GRANTED

    @Test
    fun textsShowTheDisclosureFirstAndNotNowGrantsNothing() {
        val before = granted(Manifest.permission.RECEIVE_SMS)
        ui.onNodeWithText("Warn on texts").performScrollTo().performClick()
        ui.onNodeWithText(Disclosure.TEXTS.reads).assertIsDisplayed()
        ui.onNodeWithText(Disclosure.TEXTS.shared).assertIsDisplayed()
        ui.onNodeWithText("Not now").performClick()
        ui.waitForIdle()
        assertEquals(0, ui.onAllNodesWithTextCount(Disclosure.TEXTS.reads))
        assertEquals(before, granted(Manifest.permission.RECEIVE_SMS))
        Log.i("SentinelTest", "disclosure: texts explained before the permission prompt; Not now granted nothing")
    }

    @Test
    fun linkGuardShowsTheDisclosureFirstAndNotNowLeavesItOff() {
        if (DnsGuardService.active) DnsGuardService.stop(ui.activity)
        ui.onNode(isToggleable() and hasAnySibling(hasText("Link Guard in every app", substring = true))).performScrollTo().performClick()
        ui.onNodeWithText(Disclosure.LINK_GUARD.reads).assertIsDisplayed()
        ui.onNodeWithText("Not now").performClick()
        ui.waitForIdle()
        assertFalse(DnsGuardService.active)
        Log.i("SentinelTest", "disclosure: Link Guard explained before the VPN prompt; Not now left it off")
    }

    private fun androidx.compose.ui.test.junit4.ComposeTestRule.onAllNodesWithTextCount(t: String) =
        onAllNodes(hasText(t)).fetchSemanticsNodes().size
}
