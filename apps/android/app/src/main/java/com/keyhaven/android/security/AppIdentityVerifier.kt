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

    fun defaultPinnedBrowsers(): List<AllowedAppPin> = listOf(
        AllowedAppPin(
            "com.android.chrome",
            listOf("f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83"),
        ),
        AllowedAppPin(
            "com.microsoft.emmx",
            listOf("01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9"),
        ),
        AllowedAppPin(
            "org.mozilla.firefox",
            listOf("a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04"),
        ),
        AllowedAppPin(
            "com.brave.browser",
            listOf("9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac"),
        ),
        AllowedAppPin(
            "com.sec.android.app.sbrowser",
            listOf(
                "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42",
                "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8",
            ),
        ),
    )

    fun isAllowlistedBrowser(
        packageName: String,
        callerCertSha256: String,
        pinnedBrowsers: List<AllowedAppPin> = defaultPinnedBrowsers(),
    ): Boolean {
        if (packageName !in allowlistedBrowsers || normalizeSha256Hex(callerCertSha256) == null) {
            return false
        }
        val pin = pinnedBrowsers.firstOrNull { it.packageName == packageName } ?: return false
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
        val signatures = signingInfo.apkContentsSigners ?: return emptyList()

        val sha256 = MessageDigest.getInstance("SHA-256")
        return signatures.map { sig ->
            val digest = sha256.digest(sig.toByteArray())
            digest.joinToString("") { byte -> "%02x".format(byte) }
        }
    }
}
