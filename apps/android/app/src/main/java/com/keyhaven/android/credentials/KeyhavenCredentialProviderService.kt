package com.keyhaven.android.credentials

import android.credentials.ClearCredentialStateException
import android.credentials.CreateCredentialException
import android.credentials.GetCredentialException
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.service.credentials.BeginCreateCredentialRequest
import android.service.credentials.BeginCreateCredentialResponse
import android.service.credentials.BeginGetCredentialRequest
import android.service.credentials.BeginGetCredentialResponse
import android.service.credentials.ClearCredentialStateRequest
import android.service.credentials.CredentialProviderService
import androidx.credentials.PasswordCredential
import com.keyhaven.android.core.VaultBridge
import com.keyhaven.android.security.AllowedAppPin
import com.keyhaven.android.security.AppIdentityVerifier

class KeyhavenCredentialProviderService : CredentialProviderService() {

    override fun onBeginGetCredential(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val callingApp = request.callingAppInfo
        if (callingApp == null) {
            callback.onError(GetCredentialException(GetCredentialException.TYPE_UNKNOWN, "Missing calling app identity"))
            return
        }
        val pkg = callingApp.packageName
        val digests = AppIdentityVerifier.extractSigningCertDigests(packageManager, pkg)
        if (digests.isEmpty() || digests.size > 1) {
            callback.onError(
                GetCredentialException(GetCredentialException.TYPE_UNKNOWN, "Missing or ambiguous signing certificate"),
            )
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
            callback.onError(
                GetCredentialException(GetCredentialException.TYPE_UNKNOWN, "Caller identity rejected by Keyhaven policy"),
            )
            return
        }

        callback.onResult(BeginGetCredentialResponse())
    }

    override fun onBeginCreateCredential(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request.type != PasswordCredential.TYPE_PASSWORD_CREDENTIAL) {
            callback.onError(
                CreateCredentialException(CreateCredentialException.TYPE_NO_CREATE_OPTIONS, "Passkeys ship after 1.0"),
            )
            return
        }
        callback.onResult(BeginCreateCredentialResponse())
    }

    override fun onClearCredentialState(
        request: ClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialStateException>,
    ) {
        callback.onResult(null)
    }
}
