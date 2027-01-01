package com.keyhaven.android.security

import android.content.pm.PackageManager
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
        val statements = runCatching { MiniJson.parse(assetLinksJson) as? List<*> }.getOrNull() ?: return false
        for (item in statements) {
            val st = item as? Map<*, *> ?: continue
            val target = st["target"] as? Map<*, *> ?: continue
            if (target["namespace"] != "android_app") continue
            if (target["package_name"] != packageName) continue

            val relations = st["relation"] as? List<*> ?: continue
            val hasCredRel = relations.any { rel ->
                rel == "delegate_permission/common.get_login_creds" ||
                    rel == "delegate_permission/common.handle_all_urls"
            }
            if (!hasCredRel) continue

            val fps = target["sha256_cert_fingerprints"] as? List<*> ?: continue
            for (fp in fps) {
                if (fp is String && constantTimeDigestEquals(fp, callerCertSha256)) {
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

private class MiniJson(private val src: String) {
    private var idx = 0

    companion object {
        fun parse(src: String): Any? {
            val parser = MiniJson(src)
            val v = parser.readValue()
            parser.skipWs()
            require(parser.idx == src.length) { "Trailing JSON input" }
            return v
        }
    }

    private fun skipWs() {
        while (idx < src.length && src[idx].isWhitespace()) idx++
    }

    private fun readValue(): Any? {
        skipWs()
        require(idx < src.length) { "Unexpected EOF" }
        return when (src[idx]) {
            '{' -> readObject()
            '[' -> readArray()
            '"' -> readString()
            't' -> readLiteral("true", true)
            'f' -> readLiteral("false", false)
            'n' -> readLiteral("null", null)
            else -> readNumber()
        }
    }

    private fun readObject(): Map<String, Any?> {
        idx++
        skipWs()
        val out = LinkedHashMap<String, Any?>()
        if (idx < src.length && src[idx] == '}') {
            idx++
            return out
        }
        while (true) {
            skipWs()
            require(idx < src.length && src[idx] == '"') { "Expected string key" }
            val key = readString()
            skipWs()
            require(idx < src.length && src[idx] == ':') { "Expected ':'" }
            idx++
            out[key] = readValue()
            skipWs()
            require(idx < src.length) { "Unterminated object" }
            when (src[idx++]) {
                '}' -> return out
                ',' -> continue
                else -> throw IllegalArgumentException("Expected ',' or '}'")
            }
        }
    }

    private fun readArray(): List<Any?> {
        idx++
        skipWs()
        val out = ArrayList<Any?>()
        if (idx < src.length && src[idx] == ']') {
            idx++
            return out
        }
        while (true) {
            out.add(readValue())
            skipWs()
            require(idx < src.length) { "Unterminated array" }
            when (src[idx++]) {
                ']' -> return out
                ',' -> continue
                else -> throw IllegalArgumentException("Expected ',' or ']'")
            }
        }
    }

    private fun readString(): String {
        idx++
        val sb = StringBuilder()
        while (idx < src.length) {
            val ch = src[idx++]
            when (ch) {
                '"' -> return sb.toString()
                '\\' -> {
                    require(idx < src.length) { "Unterminated escape" }
                    when (val esc = src[idx++]) {
                        '"', '\\', '/' -> sb.append(esc)
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            require(idx + 4 <= src.length) { "Invalid unicode escape" }
                            sb.append(src.substring(idx, idx + 4).toInt(16).toChar())
                            idx += 4
                        }
                        else -> throw IllegalArgumentException("Invalid escape: \\$esc")
                    }
                }
                else -> sb.append(ch)
            }
        }
        throw IllegalArgumentException("Unterminated string")
    }

    private fun readLiteral(lit: String, value: Any?): Any? {
        require(src.startsWith(lit, idx)) { "Expected $lit" }
        idx += lit.length
        return value
    }

    private fun readNumber(): String {
        val start = idx
        while (idx < src.length && src[idx] in "-0123456789+.eE") idx++
        require(idx > start) { "Unexpected char in JSON" }
        return src.substring(start, idx)
    }
}
