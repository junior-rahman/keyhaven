package com.keyhaven.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.unit.dp
import androidx.window.layout.WindowLayoutInfo
import com.keyhaven.android.core.AndroidItemSummary

@Composable
fun KeyhavenApp(
    layoutInfo: WindowLayoutInfo?,
    unlocked: Boolean,
    items: List<AndroidItemSummary>,
    onUnlockBiometric: () -> Unit,
    onLock: () -> Unit,
    onSearch: (String) -> Unit,
) {
    val widthDp = LocalConfiguration.current.screenWidthDp.dp
    val spec = computeFoldLayoutSpec(widthDp, layoutInfo)
    var selected by remember { mutableStateOf<AndroidItemSummary?>(null) }
    var query by remember { mutableStateOf("") }

    MaterialTheme {
        Surface(modifier = Modifier.fillMaxSize()) {
            if (!unlocked) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text("Keyhaven Android", style = MaterialTheme.typography.headlineMedium)
                    Text("Vault locked. Verify biometrics with Android Keystore to unlock.")
                    Button(onClick = onUnlockBiometric) {
                        Text("Unlock with Biometrics")
                    }
                }
            } else {
                AdaptiveFoldScaffold(
                    spec = spec,
                    hasSelectedItem = selected != null,
                    listPane = {
                        Column(
                            modifier = Modifier.fillMaxSize().padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text("Vault", style = MaterialTheme.typography.headlineSmall)
                                OutlinedButton(onClick = onLock) {
                                    Text("Lock")
                                }
                            }
                            OutlinedTextField(
                                value = query,
                                onValueChange = {
                                    query = it
                                    onSearch(it)
                                },
                                label = { Text("Search logins") },
                                modifier = Modifier.fillMaxWidth(),
                            )
                            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                items(items, key = { it.id }) { item ->
                                    Card(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .clickable { selected = item },
                                    ) {
                                        Column(modifier = Modifier.padding(12.dp)) {
                                            Text(item.title, style = MaterialTheme.typography.titleMedium)
                                            Text(item.username ?: "", style = MaterialTheme.typography.bodySmall)
                                        }
                                    }
                                }
                            }
                        }
                    },
                    detailPane = {
                        val item = selected
                        Column(
                            modifier = Modifier.fillMaxSize().padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            if (spec.posture == FoldPosture.FoldedCover && item != null) {
                                OutlinedButton(onClick = { selected = null }) {
                                    Text("Back to list")
                                }
                            }
                            if (item == null) {
                                Text("Select a login item to view details.")
                            } else {
                                Text(item.title, style = MaterialTheme.typography.headlineSmall)
                                Text("Username: ${item.username ?: "-"}")
                                Text("Site: ${item.site ?: "-"}")
                                Text("Tags: ${item.tags.joinToString(", ")}")
                            }
                        }
                    },
                )
            }
        }
    }
}
