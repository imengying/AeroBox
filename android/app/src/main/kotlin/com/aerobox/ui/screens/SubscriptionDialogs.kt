package com.aerobox.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.aerobox.R
import com.aerobox.data.model.Subscription
import com.aerobox.data.model.isLocalGroup
import com.aerobox.data.repository.ImportGroupTarget
import com.aerobox.ui.components.GroupPickerSection
import com.aerobox.ui.components.AppDialog
import com.aerobox.ui.components.DialogActions
import com.aerobox.ui.components.rememberGroupPickerState
import com.aerobox.viewmodel.SubscriptionEditorInput
import com.aerobox.viewmodel.SubscriptionEditorState
import kotlinx.coroutines.launch

@Composable
internal fun NodeImportDialog(
    localGroups: List<Subscription>,
    onDismiss: () -> Unit,
    onConfirm: (content: String, target: ImportGroupTarget) -> Unit
) {
    var content by remember { mutableStateOf("") }
    val holder = rememberGroupPickerState(
        suggestedName = ""
    )
    val defaultLocalGroupName = stringResource(R.string.local_group_label)

    AppDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.width(320.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 18.dp, top = 14.dp, end = 18.dp, bottom = 8.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = stringResource(R.string.add_via_nodes),
                style = MaterialTheme.typography.titleMedium
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = content,
                    onValueChange = { content = it },
                    label = { Text(stringResource(R.string.node_content)) },
                    minLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                GroupPickerSection(
                    holder = holder,
                    localGroups = localGroups
                )
            }
            DialogActions {
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.cancel))
                }
                TextButton(
                    onClick = {
                        val target = holder.state.toTarget(
                            fallbackName = "",
                            defaultName = defaultLocalGroupName
                        )
                        onConfirm(content.trim(), target)
                    },
                    enabled = content.isNotBlank()
                ) {
                    Text(stringResource(R.string.add))
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun SubscriptionEditorDialog(
    title: String,
    confirmText: String,
    isLocalGroup: Boolean = false,
    initialName: String = "",
    initialUrl: String = "",
    initialAutoUpdate: Boolean = true,
    initialUpdateInterval: Long = DEFAULT_INTERVAL_MINUTES * 60_000L,
    onDismiss: () -> Unit,
    onConfirm: suspend (name: String, url: String, autoUpdate: Boolean, updateInterval: Long) -> String?
) {
    val largeText = LocalDensity.current.fontScale >= 1.5f
    val scope = rememberCoroutineScope()
    val editor = remember(isLocalGroup, initialName, initialUrl, initialAutoUpdate, initialUpdateInterval) {
        SubscriptionEditorState(isLocalGroup, SubscriptionEditorInput(
            initialName, initialUrl, initialAutoUpdate,
            (initialUpdateInterval / 60_000L).coerceAtLeast(MIN_INTERVAL_MINUTES).toString()
        ))
    }
    val input = editor.input
    val nameLabel = stringResource(
        if (isLocalGroup) R.string.group_new_name_hint else R.string.subscription_name_optional
    )

    AppDialog(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium
            )
            Spacer(Modifier.height(14.dp))

            OutlinedTextField(
                value = input.name,
                onValueChange = { value -> editor.edit { it.copy(name = value) } },
                label = { Text(nameLabel) },
                enabled = !editor.submitting,
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            if (!isLocalGroup) {
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = input.url,
                    textStyle = androidx.compose.material3.LocalTextStyle.current.copy(
                        textDirection = androidx.compose.ui.text.style.TextDirection.Ltr,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Left
                    ),
                    onValueChange = { value -> editor.edit { it.copy(url = value) } },
                    label = { Text(stringResource(R.string.subscription_url)) },
                    enabled = !editor.submitting,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(Modifier.height(12.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    itemVerticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stringResource(R.string.subscription_auto_update),
                        modifier = if (largeText) Modifier.fillMaxWidth()
                            else Modifier.weight(1f).padding(end = 12.dp),
                        style = MaterialTheme.typography.bodyLarge
                    )
                    Switch(
                        checked = input.autoUpdate,
                        enabled = !editor.submitting,
                        onCheckedChange = { value -> editor.edit { it.copy(autoUpdate = value) } }
                    )
                }
                if (input.autoUpdate) {
                    Spacer(Modifier.height(8.dp))
                    val intervalLabel = stringResource(R.string.subscription_update_interval_minutes)
                    if (largeText) {
                        Text(intervalLabel, style = MaterialTheme.typography.bodyMedium)
                        Spacer(Modifier.height(8.dp))
                    }
                    OutlinedTextField(
                        value = input.intervalMinutes,
                        onValueChange = { value ->
                            editor.edit { it.copy(intervalMinutes = value.filter(Char::isDigit)) }
                        },
                        enabled = !editor.submitting,
                        label = if (largeText) null else { { Text(intervalLabel) } },
                        supportingText = {
                            Text(
                                text = if (editor.intervalValid) {
                                    stringResource(R.string.subscription_update_interval_hint)
                                } else {
                                    stringResource(R.string.subscription_auto_update_invalid_interval)
                                }
                            )
                        },
                        isError = !editor.intervalValid,
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.fillMaxWidth().semantics {
                            if (largeText) contentDescription = intervalLabel
                        }
                    )
                }
            }

            editor.error?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            Spacer(Modifier.height(12.dp))
            DialogActions {
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.cancel))
                }
                TextButton(
                    onClick = {
                        scope.launch {
                            if (editor.submit(onConfirm)) onDismiss()
                        }
                    },
                    enabled = editor.canSubmit
                ) {
                    if (editor.submitting) {
                        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                    } else Text(confirmText)
                }
            }
        }
    }
}

private const val MIN_INTERVAL_MINUTES = 15L
private const val DEFAULT_INTERVAL_MINUTES = 24L * 60L
