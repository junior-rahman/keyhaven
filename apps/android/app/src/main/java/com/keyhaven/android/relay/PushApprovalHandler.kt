package com.keyhaven.android.relay

import android.app.Activity
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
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
import androidx.compose.ui.unit.dp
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

class PushApprovalActivity : ComponentActivity() {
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
            var holdStarted by remember { mutableStateOf(false) }

            LaunchedEffect(holdStarted) {
                if (holdStarted && remainingMs > 0) {
                    while (remainingMs > 0) {
                        delay(50L)
                        remainingMs = (remainingMs - 50L).coerceAtLeast(0L)
                    }
                    PushApprovalHandler.submitDecision(requestId, approved = true)
                    setResult(Activity.RESULT_OK)
                    finish()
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
                        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                            Button(onClick = { holdStarted = true }) {
                                Text(if (holdStarted) "Holding (${remainingMs}ms)..." else "Hold 1s & Approve")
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
}
