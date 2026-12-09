package com.keyhaven.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.keyhaven.android.core.AndroidAutofillMatch
import com.keyhaven.android.core.AndroidItemSummary
import com.keyhaven.android.core.CoreVaultAdapter
import com.keyhaven.android.core.VaultBridge
import com.keyhaven.android.security.AllowedAppPin
import com.keyhaven.android.security.AppIdentityVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AutofillSecurityInstrumentedTest {
    private val chromeCert = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"
    private val githubCert = "1111111111111111111111111111111111111111111111111111111111111111"
    private val chaseCert = "2222222222222222222222222222222222222222222222222222222222222222"
    private val wrongCert = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

    @Test
    fun chromeAndTwoAllowlistedAppsFillWhileWrongSignatureAppIsRefused() {
        val dalJson = """
            [{
              "relation": ["delegate_permission/common.get_login_creds"],
              "target": {
                "namespace": "android_app",
                "package_name": "com.chase.sig.android",
                "sha256_cert_fingerprints": ["$chaseCert"]
              }
            }]
        """.trimIndent()
        val pins = listOf(AllowedAppPin("com.github.android", listOf(githubCert)))

        VaultBridge.activeAdapter = object : CoreVaultAdapter {
            override fun isUnlocked() = true
            override fun search(query: String): List<AndroidItemSummary> = emptyList()
            override fun lock() {}
            override fun generatePassword(length: Int) = "generated"
            override fun matchForAutofill(
                callerPackage: String,
                callerCertSha256: String,
                webOrigin: String?,
                allowedApps: List<AllowedAppPin>,
                assetLinksJson: String?,
            ): List<AndroidAutofillMatch> {
                if (webOrigin != null) {
                    require(
                        AppIdentityVerifier.isAllowlistedBrowser(
                            callerPackage,
                            callerCertSha256,
                            AppIdentityVerifier.defaultPinnedBrowsers(),
                        ),
                    )
                    return listOf(AndroidAutofillMatch("1", "GitHub", "juel", "PW-GH"))
                }
                require(AppIdentityVerifier.matchNativeApp(callerPackage, callerCertSha256, allowedApps, assetLinksJson))
                return listOf(AndroidAutofillMatch("2", callerPackage, "juel", "PW-APP"))
            }
        }

        val chrome = VaultBridge.matchForAutofill("com.android.chrome", chromeCert, "https://github.com", pins)
        assertEquals(1, chrome.size)

        val githubApp = VaultBridge.matchForAutofill("com.github.android", githubCert, null, pins)
        assertEquals(1, githubApp.size)

        val chaseApp = VaultBridge.matchForAutofill("com.chase.sig.android", chaseCert, null, pins, dalJson)
        assertEquals(1, chaseApp.size)

        assertThrows(IllegalArgumentException::class.java) {
            VaultBridge.matchForAutofill("com.github.android", wrongCert, null, pins)
        }
        assertThrows(IllegalArgumentException::class.java) {
            VaultBridge.matchForAutofill("com.chase.sig.android", wrongCert, null, pins, dalJson)
        }
    }
}
