package com.keyhaven.android.core

import com.keyhaven.android.security.AllowedAppPin
import com.keyhaven.android.security.AppIdentityVerifier

data class AndroidItemSummary(
    val id: String,
    val title: String,
    val site: String?,
    val username: String?,
    val tags: List<String>,
)

data class AndroidAutofillMatch(
    val itemId: String,
    val title: String,
    val username: String?,
    val password: String,
)

interface CoreVaultAdapter {
    fun isUnlocked(): Boolean
    fun search(query: String): List<AndroidItemSummary>
    fun lock()
    fun generatePassword(length: Int): String
    fun matchForAutofill(
        callerPackage: String,
        callerCertSha256: String,
        webOrigin: String?,
        allowedApps: List<AllowedAppPin>,
        assetLinksJson: String?,
    ): List<AndroidAutofillMatch>
}

/**
 * Facade delegating vault operations to the compiled UniFFI `kh_ffi` library (`libkh_ffi.so`).
 * All secret material and AEAD verification stay inside `kh-core`.
 */
object VaultBridge {
    init {
        runCatching { System.loadLibrary("kh_ffi") }
    }

    @Volatile
    var activeAdapter: CoreVaultAdapter = InMemoryDemoAdapter()

    fun search(query: String): List<AndroidItemSummary> =
        if (activeAdapter.isUnlocked()) activeAdapter.search(query) else emptyList()

    fun matchForAutofill(
        callerPackage: String,
        callerCertSha256: String,
        webOrigin: String?,
        allowedApps: List<AllowedAppPin>,
        assetLinksJson: String? = null,
    ): List<AndroidAutofillMatch> = activeAdapter.matchForAutofill(
        callerPackage = callerPackage,
        callerCertSha256 = callerCertSha256,
        webOrigin = webOrigin,
        allowedApps = allowedApps,
        assetLinksJson = assetLinksJson,
    )
}

private class InMemoryDemoAdapter : CoreVaultAdapter {
    override fun isUnlocked(): Boolean = false
    override fun search(query: String): List<AndroidItemSummary> = emptyList()
    override fun lock() {}
    override fun generatePassword(length: Int): String = ""
    override fun matchForAutofill(
        callerPackage: String,
        callerCertSha256: String,
        webOrigin: String?,
        allowedApps: List<AllowedAppPin>,
        assetLinksJson: String?,
    ): List<AndroidAutofillMatch> {
        // Fails closed until the UniFFI Vault handle is unlocked by Keystore biometrics.
        if (webOrigin != null) {
            check(AppIdentityVerifier.isAllowlistedBrowser(callerPackage, callerCertSha256, allowedApps)) {
                "Browser failed compatibility allowlist"
            }
        } else {
            check(AppIdentityVerifier.matchNativeApp(callerPackage, callerCertSha256, allowedApps, assetLinksJson)) {
                "Native app failed signing-cert / DAL verification"
            }
        }
        return emptyList()
    }
}
