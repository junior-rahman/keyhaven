package com.keyhaven.android.core

import com.keyhaven.android.security.AllowedAppPin
import com.keyhaven.android.security.AppIdentityVerifier
import uniffi.kh_ffi.AndroidAutofillRequest
import uniffi.kh_ffi.AutofillAppRule
import uniffi.kh_ffi.CreatedVaultResult
import uniffi.kh_ffi.Vault
import uniffi.kh_ffi.createVault as ffiCreateVault
import uniffi.kh_ffi.isAllowlistedAndroidBrowser
import uniffi.kh_ffi.verifyAssetLinksJson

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
 * All secret material and AEAD verification stay inside `kh-core`; the refuse-everything fallback
 * adapter is used only when `libkh_ffi.so` cannot be loaded (e.g., plain JVM unit tests).
 */
object VaultBridge {
    val isNativeLibraryLoaded: Boolean = runCatching { System.loadLibrary("kh_ffi") }.isSuccess

    @Volatile
    var activeAdapter: CoreVaultAdapter =
        if (isNativeLibraryLoaded) NativePreOpenAdapter() else InMemoryDemoAdapter()

    fun useVault(vault: Vault): UniFfiVaultAdapter {
        val adapter = UniFfiVaultAdapter(vault)
        activeAdapter = adapter
        return adapter
    }

    fun openVault(path: String): UniFfiVaultAdapter {
        check(isNativeLibraryLoaded) { "libkh_ffi.so is not loaded" }
        return useVault(Vault.open(path))
    }

    fun createVault(path: String, password: String): Pair<UniFfiVaultAdapter, CreatedVaultResult> {
        check(isNativeLibraryLoaded) { "libkh_ffi.so is not loaded" }
        val created = ffiCreateVault(path, password)
        return useVault(created.vault) to created
    }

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

class UniFfiVaultAdapter(val nativeVault: Vault) : CoreVaultAdapter {
    override fun isUnlocked(): Boolean = nativeVault.isUnlocked()

    override fun search(query: String): List<AndroidItemSummary> =
        nativeVault.search(query).map { item ->
            AndroidItemSummary(
                id = item.id,
                title = item.title,
                site = item.site,
                username = item.username,
                tags = item.tags,
            )
        }

    override fun lock() {
        nativeVault.lock()
    }

    override fun generatePassword(length: Int): String =
        nativeVault.generatePassword(
            length = length.coerceAtLeast(1).toUInt(),
            uppercase = true,
            lowercase = true,
            digits = true,
            symbols = true,
        )

    override fun matchForAutofill(
        callerPackage: String,
        callerCertSha256: String,
        webOrigin: String?,
        allowedApps: List<AllowedAppPin>,
        assetLinksJson: String?,
    ): List<AndroidAutofillMatch> {
        val req = AndroidAutofillRequest(
            callerPackage = callerPackage,
            callerCertSha256 = callerCertSha256,
            webOrigin = webOrigin,
            allowedApps = allowedApps.map { AutofillAppRule(it.packageName, it.certSha256Digests) },
            assetLinksJson = assetLinksJson,
        )
        return nativeVault.matchForAutofill(req).map { cred ->
            AndroidAutofillMatch(
                itemId = cred.itemId,
                title = cred.title,
                username = cred.username,
                password = cred.password,
            )
        }
    }
}

/**
 * Used when `libkh_ffi.so` is loaded before any vault file is opened/unlocked:
 * routes identity verification through real `kh_ffi` exports and returns no credentials.
 */
private class NativePreOpenAdapter : CoreVaultAdapter {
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
        if (webOrigin != null) {
            check(isAllowlistedAndroidBrowser(callerPackage, callerCertSha256)) {
                "Browser failed kh_ffi compatibility allowlist"
            }
        } else {
            val pinned = allowedApps.any { pin ->
                pin.packageName == callerPackage &&
                    pin.certSha256Digests.any { AppIdentityVerifier.constantTimeDigestEquals(it, callerCertSha256) }
            }
            val dalMatched = assetLinksJson != null &&
                verifyAssetLinksJson(assetLinksJson, callerPackage, callerCertSha256)
            check(pinned || dalMatched) {
                "Native app failed signing-cert / kh_ffi DAL verification"
            }
        }
        return emptyList()
    }
}

/**
 * Fallback refuse-everything adapter used ONLY when `libkh_ffi.so` is absent (for example on JVM tests).
 */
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
        if (webOrigin != null) {
            check(AppIdentityVerifier.isAllowlistedBrowser(callerPackage, callerCertSha256, AppIdentityVerifier.defaultPinnedBrowsers())) {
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
