package com.keyhaven.android

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.window.layout.WindowInfoTracker
import com.keyhaven.android.core.AndroidItemSummary
import com.keyhaven.android.core.VaultBridge
import com.keyhaven.android.crypto.KeystoreDeviceKey
import com.keyhaven.android.ui.KeyhavenApp

class MainActivity : FragmentActivity() {
    private var unlocked by mutableStateOf(false)
    private var items by mutableStateOf<List<AndroidItemSummary>>(emptyList())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        val windowInfoFlow = WindowInfoTracker.getOrCreate(this).windowLayoutInfo(this)

        setContent {
            val layoutInfo by windowInfoFlow.collectAsState(initial = null)
            KeyhavenApp(
                layoutInfo = layoutInfo,
                unlocked = unlocked,
                items = items,
                onUnlockBiometric = {
                    if (KeystoreDeviceKey.canUseStrongBiometrics(this)) {
                        KeystoreDeviceKey.unlockWithBiometricPrompt(
                            activity = this,
                            onSuccess = {
                                unlocked = VaultBridge.activeAdapter.isUnlocked()
                                items = VaultBridge.search("")
                            },
                            onError = {},
                        )
                    }
                },
                onLock = {
                    VaultBridge.activeAdapter.lock()
                    unlocked = false
                    items = emptyList()
                },
                onSearch = { q ->
                    items = VaultBridge.search(q)
                },
            )
        }
    }
}
