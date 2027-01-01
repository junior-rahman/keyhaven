package com.keyhaven.android

import com.keyhaven.android.core.VaultBridge
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultBridgeTest {
    private val rogueCert = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"

    @Test
    fun jvmFallbackFailsClosedWithoutNativeLibrary() {
        assertFalse(VaultBridge.isNativeLibraryLoaded)
        assertFalse(VaultBridge.activeAdapter.isUnlocked())
        assertTrue(VaultBridge.search("").isEmpty())

        val deniedBrowser = runCatching {
            VaultBridge.matchForAutofill(
                callerPackage = "com.rogue.browser",
                callerCertSha256 = rogueCert,
                webOrigin = "https://github.com",
                allowedApps = emptyList(),
                assetLinksJson = null,
            )
        }
        assertTrue(deniedBrowser.isFailure)
    }
}
