package com.keyhaven.android.relay

import android.app.Activity
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.keyhaven.android.crypto.KeystoreDeviceKey
import kotlinx.coroutines.delay

data class RelayPushRequest(
    val requestId: String,
    val profile: String,
    val action: String,
    val itemTitle: String,
    val targetOrigin: String?,
    val reasonFromAi: String?,
)

object PushApprovalHandler {
    @Volatile
    var lastDecision: Pair<String, Boolean>? = null

    fun submitDecision(requestId: String, approved: Boolean) {
        lastDecision = requestId to approved
    }
}

class PushApprovalActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)

        val requestId = intent.getStringExtra("requestId") ?: ""
        val profile = intent.getStringExtra("profile") ?: "remote-ai"
        val action = intent.getStringExtra("action") ?: "totp"
        val itemTitle = intent.getStringExtra("itemTitle") ?: "Unknown item"
        val targetOrigin = intent.getStringExtra("targetOrigin")
        val reason = intent.getStringExtra("reason")

        setContent {
            var remainingMs by remember { mutableLongStateOf(1000L) }
            var holdActive by remember { mutableStateOf(false) }
            var statusMessage by remember { mutableStateOf<String?>(null) }

            LaunchedEffect(holdActive) {
                if (holdActive) {
                    remainingMs = 1000L
                    while (holdActive && remainingMs > 0) {
                        delay(50L)
                        remainingMs = (remainingMs - 50L).coerceAtLeast(0L)
                    }
                    if (holdActive && remainingMs == 0L) {
                        holdActive = false
                        promptBiometricApproval(
                            requestId = requestId,
                            itemTitle = itemTitle,
                            onDenied = { reasonText ->
                                statusMessage = reasonText
                                remainingMs = 1000L
                            },
                        )
                    }
                } else {
                    remainingMs = 1000L
                }
            }

            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        modifier = Modifier.padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text("Remote Approval Request", style = MaterialTheme.typography.headlineSmall)
                        Text("Profile: $profile | Action: $action")
                        Text("Item: $itemTitle")
                        if (!targetOrigin.isNullOrBlank()) {
                            Text("Target origin: $targetOrigin")
                        }
                        if (!reason.isNullOrBlank()) {
                            Text("AI reason (not verified): $reason")
                        }
                        if (!statusMessage.isNullOrBlank()) {
                            Text(statusMessage!!, color = MaterialTheme.colorScheme.error)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Surface(
                                shape = MaterialTheme.shapes.small,
                                color = MaterialTheme.colorScheme.primary,
                                contentColor = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.pointerInput(Unit) {
                                    detectTapGestures(
                                        onPress = {
                                            holdActive = true
                                            try {
                                                tryAwaitRelease()
                                            } finally {
                                                holdActive = false
                                            }
                                        },
                                    )
                                },
                            ) {
                                Box(modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp)) {
                                    Text(if (holdActive) "Holding (${remainingMs}ms)..." else "Hold 1s & Verify")
                                }
                            }
                            OutlinedButton(onClick = {
                                PushApprovalHandler.submitDecision(requestId, approved = false)
                                setResult(Activity.RESULT_CANCELED)
                                finish()
                            }) {
                                Text("Deny")
                            }
                        }
                    }
                }
            }
        }
    }

    private fun promptBiometricApproval(
        requestId: String,
        itemTitle: String,
        onDenied: (String) -> Unit,
    ) {
        if (!KeystoreDeviceKey.canUseStrongBiometrics(this)) {
            onDenied("Strong biometric authentication is required to approve remote requests")
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    PushApprovalHandler.submitDecision(requestId, approved = true)
                    setResult(Activity.RESULT_OK)
                    finish()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onDenied(errString.toString())
                }

                override fun onAuthenticationFailed() {
                    onDenied("Biometric verification failed")
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Approve Keyhaven Request")
            .setSubtitle("Verify presence for $itemTitle")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info)
    }
}
