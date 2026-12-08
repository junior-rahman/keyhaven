package com.keyhaven.android

import com.keyhaven.android.security.AllowedAppPin
import com.keyhaven.android.security.AppIdentityVerifier
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppIdentityVerifierTest {
    private val chromeCert = "38918a453d07199354f8b19af05ec6562ced5788a9641e25a934a1a94d8c0f01"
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
        assertFalse(AppIdentityVerifier.isAllowlistedBrowser("com.rogue.browser", rogueCert))

        assertTrue(AppIdentityVerifier.matchNativeApp("com.github.android", githubCert, pins, null))
        assertTrue(AppIdentityVerifier.matchNativeApp("com.chase.sig.android", chaseCert, pins, dalJson))

        assertFalse(AppIdentityVerifier.matchNativeApp("com.github.android", rogueCert, pins, null))
        assertFalse(AppIdentityVerifier.matchNativeApp("com.chase.sig.android", rogueCert, pins, dalJson))
    }
}
