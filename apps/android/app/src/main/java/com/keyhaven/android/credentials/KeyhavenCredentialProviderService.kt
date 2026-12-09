package com.keyhaven.android.credentials

import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.service.credentials.BeginCreateCredentialRequest
import android.service.credentials.BeginCreateCredentialResponse
import android.service.credentials.BeginGetCredentialRequest
import android.service.credentials.BeginGetCredentialResponse
import android.service.credentials.ClearCredentialStateRequest
import android.service.credentials.CredentialProviderService
import androidx.credentials.PasswordCredential
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import com.keyhaven.android.core.VaultBridge
import com.keyhaven.android.security.AllowedAppPin
import com.keyhaven.android.security.AppIdentityVerifier

class KeyhavenCredentialProviderService : CredentialProviderService() {

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val callingApp = request.callingAppInfo
        if (callingApp == null) {
            callback.onError(GetCredentialUnknownException("Missing calling app identity"))
            return
        }
        val pkg = callingApp.packageName
        val digests = AppIdentityVerifier.extractSigningCertDigests(packageManager, pkg)
        if (digests.isEmpty() || digests.size > 1) {
            callback.onError(GetCredentialUnknownException("Missing or ambiguous signing certificate"))
            return
        }
        val certHex = digests.first()

        val origin = callingApp.origin
        val hasPasswordOption = request.beginGetCredentialOptions.any { opt ->
            opt.type == PasswordCredential.TYPE_PASSWORD_CREDENTIAL
        }
        if (!hasPasswordOption) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }

        val allowed = runCatching {
            VaultBridge.matchForAutofill(
                callerPackage = pkg,
                callerCertSha256 = certHex,
                webOrigin = origin,
                allowedApps = emptyList<AllowedAppPin>(),
                assetLinksJson = null,
            )
        }
        if (allowed.isFailure) {
            callback.onError(GetCredentialUnknownException("Caller identity rejected by Keyhaven policy"))
            return
        }

        callback.onResult(BeginGetCredentialResponse())
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request.type != PasswordCredential.TYPE_PASSWORD_CREDENTIAL) {
            callback.onError(CreateCredentialUnsupportedException("Passkeys ship after 1.0"))
            return
        }
        callback.onResult(BeginCreateCredentialResponse())
    }

    override fun onClearCredentialStateRequest(
        request: ClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, android.credentials.ClearCredentialStateException>,
    ) {
        callback.onResult(null)
    }
}
