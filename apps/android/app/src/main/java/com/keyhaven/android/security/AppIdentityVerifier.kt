package com.keyhaven.android.security

import android.content.pm.PackageManager
import org.json.JSONArray
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

data class AllowedAppPin(
    val packageName: String,
    val certSha256Digests: List<String>,
)

object AppIdentityVerifier {
    val allowlistedBrowsers: Set<String> = setOf(
        "com.android.chrome",
        "com.microsoft.emmx",
        "org.mozilla.firefox",
        "com.brave.browser",
        "com.sec.android.app.sbrowser",
    )

    fun normalizeSha256Hex(raw: String): String? {
        val hex = raw.filter { !it.isWhitespace() && it != ':' }.lowercase()
        if (hex.length != 64) return null
        if (!hex.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return hex
    }

    fun constantTimeDigestEquals(a: String, b: String): Boolean {
        val na = normalizeSha256Hex(a) ?: return false
        val nb = normalizeSha256Hex(b) ?: return false
        return MessageDigest.isEqual(
            na.toByteArray(StandardCharsets.US_ASCII),
            nb.toByteArray(StandardCharsets.US_ASCII),
        )
    }

    fun isAllowlistedBrowser(
        packageName: String,
        callerCertSha256: String,
        pinnedBrowsers: List<AllowedAppPin> = emptyList(),
    ): Boolean {
        if (packageName !in allowlistedBrowsers || normalizeSha256Hex(callerCertSha256) == null) {
            return false
        }
        val pin = pinnedBrowsers.firstOrNull { it.packageName == packageName } ?: return true
        return pin.certSha256Digests.any { constantTimeDigestEquals(it, callerCertSha256) }
    }

    fun verifyAssetLinks(assetLinksJson: String, packageName: String, callerCertSha256: String): Boolean {
        if (packageName.isBlank() || normalizeSha256Hex(callerCertSha256) == null) return false
        val statements = runCatching { JSONArray(assetLinksJson) }.getOrNull() ?: return false
        for (i in 0 until statements.length()) {
            val st = statements.optJSONObject(i) ?: continue
            val target = st.optJSONObject("target") ?: continue
            if (target.optString("namespace") != "android_app") continue
            if (target.optString("package_name") != packageName) continue

            val relations = st.optJSONArray("relation") ?: continue
            var hasCredRel = false
            for (r in 0 until relations.length()) {
                val rel = relations.optString(r)
                if (rel == "delegate_permission/common.get_login_creds" ||
                    rel == "delegate_permission/common.handle_all_urls"
                ) {
                    hasCredRel = true
                    break
                }
            }
            if (!hasCredRel) continue

            val fps = target.optJSONArray("sha256_cert_fingerprints") ?: continue
            for (f in 0 until fps.length()) {
                if (constantTimeDigestEquals(fps.optString(f), callerCertSha256)) {
                    return true
                }
            }
        }
        return false
    }

    fun matchNativeApp(
        callerPackage: String,
        callerCertSha256: String,
        allowedApps: List<AllowedAppPin>,
        assetLinksJson: String? = null,
    ): Boolean {
        if (callerPackage.isBlank() || normalizeSha256Hex(callerCertSha256) == null) return false
        val ruleMatched = allowedApps.any { pin ->
            pin.packageName == callerPackage &&
                pin.certSha256Digests.any { constantTimeDigestEquals(it, callerCertSha256) }
        }
        if (ruleMatched) return true
        return assetLinksJson != null && verifyAssetLinks(assetLinksJson, callerPackage, callerCertSha256)
    }

    fun extractSigningCertDigests(pm: PackageManager, packageName: String): List<String> {
        val pkgInfo = runCatching {
            pm.getPackageInfo(
                packageName,
                PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
            )
        }.getOrNull() ?: return emptyList()

        val signingInfo = pkgInfo.signingInfo ?: return emptyList()
        val signatures = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory
        } ?: return emptyList()

        val sha256 = MessageDigest.getInstance("SHA-256")
        return signatures.map { sig ->
            val digest = sha256.digest(sig.toByteArray())
            digest.joinToString("") { byte -> "%02x".format(byte) }
        }
    }
}
