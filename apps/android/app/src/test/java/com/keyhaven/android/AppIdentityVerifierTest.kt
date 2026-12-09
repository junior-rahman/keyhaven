package com.keyhaven.android

import com.keyhaven.android.autofill.KeyhavenAutofillService
import com.keyhaven.android.autofill.ObservedWebField
import com.keyhaven.android.security.AllowedAppPin
import com.keyhaven.android.security.AppIdentityVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppIdentityVerifierTest {
    private val chromeCert = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"
    private val githubCert = "1111111111111111111111111111111111111111111111111111111111111111"
    private val chaseCert = "2222222222222222222222222222222222222222222222222222222222222222"
    private val rogueCert = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

    @Test
    fun allowsChromeAndVerifiedAppsRefusesWrongSignatureAndUnlistedBrowser() {
        val pins = listOf(AllowedAppPin("com.github.android", listOf(githubCert)))
        val dalJson = """
            [{
              "relation": ["delegate_permission/common.get_login_creds"],
              "target": {
                "namespace": "android_app",
                "package_name": "com.chase.sig.android",
                "sha256_cert_fingerprints": ["22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22"]
              }
            }]
        """.trimIndent()

        assertTrue(AppIdentityVerifier.isAllowlistedBrowser("com.android.chrome", chromeCert))
        assertFalse(AppIdentityVerifier.isAllowlistedBrowser("org.mozilla.firefox", rogueCert))
        assertFalse(AppIdentityVerifier.isAllowlistedBrowser("com.android.chrome", chromeCert, emptyList()))
        assertFalse(AppIdentityVerifier.isAllowlistedBrowser("com.rogue.browser", rogueCert))

        assertTrue(AppIdentityVerifier.matchNativeApp("com.github.android", githubCert, pins, null))
        assertTrue(AppIdentityVerifier.matchNativeApp("com.chase.sig.android", chaseCert, pins, dalJson))

        assertFalse(AppIdentityVerifier.matchNativeApp("com.github.android", rogueCert, pins, null))
        assertFalse(AppIdentityVerifier.matchNativeApp("com.chase.sig.android", rogueCert, pins, dalJson))
    }

    @Test
    fun autofillRefusesHttpDowngradeAndCrossOriginWebContext() {
        assertEquals(
            "https://github.com",
            KeyhavenAutofillService.resolveStrictHttpsWebOrigin(
                listOf(ObservedWebField("https", "github.com", isPasswordField = true)),
            ),
        )
        assertNull(
            KeyhavenAutofillService.resolveStrictHttpsWebOrigin(
                listOf(ObservedWebField("http", "github.com", isPasswordField = true)),
            ),
        )
        assertNull(
            KeyhavenAutofillService.resolveStrictHttpsWebOrigin(
                listOf(
                    ObservedWebField("https", "github.com", isPasswordField = false),
                    ObservedWebField("https", "evil.example", isPasswordField = true),
                ),
            ),
        )
    }
}
