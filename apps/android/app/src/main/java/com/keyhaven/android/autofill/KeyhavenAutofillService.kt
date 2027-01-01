package com.keyhaven.android.autofill

import android.app.assist.AssistStructure
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.keyhaven.android.core.VaultBridge
import com.keyhaven.android.security.AllowedAppPin
import com.keyhaven.android.security.AppIdentityVerifier

data class ParsedLoginStructure(
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val webOrigin: String?,
    val hasConflictingWebContext: Boolean,
)

data class ObservedWebField(
    val webScheme: String?,
    val webDomain: String?,
    val isPasswordField: Boolean,
)

class KeyhavenAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val context = request.fillContexts.lastOrNull() ?: run {
            callback.onSuccess(null)
            return
        }
        val structure = context.structure
        val callerPackage = structure.activityComponent.packageName
        val parsed = parseStructure(structure)
        if (parsed.passwordId == null) {
            callback.onSuccess(null)
            return
        }

        val digests = AppIdentityVerifier.extractSigningCertDigests(packageManager, callerPackage)
        if (digests.isEmpty() || digests.size > 1) {
            callback.onSuccess(null)
            return
        }
        val primaryCert = digests.first()

        // Only allowlisted pinned browsers may assert an HTTPS webOrigin; HTTP or mixed-origin views fail closed.
        if (parsed.hasConflictingWebContext) {
            callback.onSuccess(null)
            return
        }
        val webOrigin = parsed.webOrigin?.let { origin ->
            if (!AppIdentityVerifier.isAllowlistedBrowser(callerPackage, primaryCert, AppIdentityVerifier.defaultPinnedBrowsers())) {
                callback.onSuccess(null)
                return
            }
            origin
        }

        val matches = runCatching {
            VaultBridge.matchForAutofill(
                callerPackage = callerPackage,
                callerCertSha256 = primaryCert,
                webOrigin = webOrigin,
                allowedApps = defaultPinnedApps(),
                assetLinksJson = null,
            )
        }.getOrElse {
            callback.onSuccess(null)
            return
        }

        if (matches.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val responseBuilder = FillResponse.Builder()
        for (cred in matches) {
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, "${cred.title} (${cred.username ?: "login"})")
            }
            val dsBuilder = Dataset.Builder(presentation)
            if (parsed.usernameId != null && cred.username != null) {
                dsBuilder.setValue(parsed.usernameId, AutofillValue.forText(cred.username))
            }
            dsBuilder.setValue(parsed.passwordId, AutofillValue.forText(cred.password))
            responseBuilder.addDataset(dsBuilder.build())
        }
        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    companion object {
        fun defaultPinnedApps(): List<AllowedAppPin> = emptyList()

        fun resolveStrictHttpsWebOrigin(fields: List<ObservedWebField>): String? {
            val passwordFields = fields.filter { it.isPasswordField }
            if (passwordFields.isEmpty()) return null
            val domainNodes = fields.filter { !it.webDomain.isNullOrBlank() }
            if (domainNodes.isEmpty()) return null

            // Any non-HTTPS scheme (including HTTP downgrade) or conflicting domain across frames aborts.
            if (domainNodes.any { !it.webScheme.equals("https", ignoreCase = true) }) {
                return null
            }
            val uniqueDomains = domainNodes.mapNotNull { it.webDomain?.trim()?.lowercase() }.toSet()
            if (uniqueDomains.size != 1) {
                return null
            }
            val singleDomain = uniqueDomains.first()
            // The password field itself must live under the verified HTTPS domain subtree.
            val pw = passwordFields.first()
            if (!pw.webScheme.equals("https", ignoreCase = true) || pw.webDomain?.trim()?.lowercase() != singleDomain) {
                return null
            }
            return "https://$singleDomain"
        }

        fun parseStructure(structure: AssistStructure): ParsedLoginStructure {
            var usernameId: AutofillId? = null
            var passwordId: AutofillId? = null
            val observedWeb = mutableListOf<ObservedWebField>()
            var sawAnyDomain = false

            fun visit(node: AssistStructure.ViewNode, inheritedScheme: String?, inheritedDomain: String?) {
                val effectiveDomain = node.webDomain?.takeIf { it.isNotBlank() } ?: inheritedDomain
                val effectiveScheme = node.webScheme?.takeIf { it.isNotBlank() } ?: inheritedScheme
                if (!effectiveDomain.isNullOrBlank()) {
                    sawAnyDomain = true
                    observedWeb.add(ObservedWebField(effectiveScheme, effectiveDomain, isPasswordField = false))
                }

                val hints = node.autofillHints ?: emptyArray()
                val hintLower = (node.hint ?: "").lowercase()
                if (hints.any { it.contains("password", ignoreCase = true) } || hintLower.contains("password")) {
                    if (passwordId == null) {
                        passwordId = node.autofillId
                        observedWeb.add(ObservedWebField(effectiveScheme, effectiveDomain, isPasswordField = true))
                    }
                } else if (
                    hints.any { it.contains("username", ignoreCase = true) || it.contains("email", ignoreCase = true) } ||
                    hintLower.contains("email") ||
                    hintLower.contains("user")
                ) {
                    if (usernameId == null) usernameId = node.autofillId
                }
                for (i in 0 until node.childCount) {
                    visit(node.getChildAt(i), effectiveScheme, effectiveDomain)
                }
            }

            for (w in 0 until structure.windowNodeCount) {
                visit(structure.getWindowNodeAt(w).rootViewNode, null, null)
            }
            val verifiedOrigin = if (sawAnyDomain) resolveStrictHttpsWebOrigin(observedWeb) else null
            return ParsedLoginStructure(
                usernameId = usernameId,
                passwordId = passwordId,
                webOrigin = verifiedOrigin,
                hasConflictingWebContext = sawAnyDomain && verifiedOrigin == null,
            )
        }
    }
}
