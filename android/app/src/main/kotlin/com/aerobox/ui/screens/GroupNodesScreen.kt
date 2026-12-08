package com.aerobox.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aerobox.viewmodel.AppViewModelFactory
import androidx.lifecycle.viewmodel.compose.viewModel
import com.aerobox.R
import com.aerobox.data.model.ProxyNode
import com.aerobox.data.model.Subscription
import com.aerobox.data.model.isLocalGroup
import com.aerobox.ui.components.AppDialog
import com.aerobox.ui.components.DialogActions
import com.aerobox.ui.components.AppSnackbarHost
import com.aerobox.ui.components.SettingItemPosition
import com.aerobox.ui.components.settingItemPosition
import com.aerobox.ui.components.settingItemShape
import com.aerobox.viewmodel.GroupNodesViewModel
import kotlinx.coroutines.flow.map

private data class SubscriptionSnapshot(val value: Subscription?)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GroupNodesScreen(
    subscriptionId: Long,
    onEditNode: (Long) -> Unit,
    onNavigateBack: () -> Unit,
    viewModel: GroupNodesViewModel = viewModel(factory = AppViewModelFactory)
) {
    val isUngrouped = subscriptionId == 0L
    val subscriptionSnapshot by remember(viewModel, subscriptionId) {
        viewModel.observeSubscription(subscriptionId).map { SubscriptionSnapshot(it) }
    }
        .collectAsStateWithLifecycle(initialValue = null)
    val subscription = subscriptionSnapshot?.value
    val nodes by remember(viewModel, subscriptionId) { viewModel.observeNodes(subscriptionId) }
        .collectAsStateWithLifecycle(initialValue = emptyList())
    val operationBusy by viewModel.busy.collectAsStateWithLifecycle()
    val message by viewModel.message.collectAsStateWithLifecycle()
    val snackbar = remember { SnackbarHostState() }
    LaunchedEffect(message) {
        message?.let { snackbar.showSnackbar(it); viewModel.dismissMessage() }
    }

    var deleteNodeTarget by remember { mutableStateOf<ProxyNode?>(null) }
    var showRenameDialog by remember { mutableStateOf(false) }
    var showDeleteGroupDialog by remember { mutableStateOf(false) }

    // Wait for a database result before treating a missing row as deleted.
    // A newly restored composition briefly has no value when returning from the editor.
    LaunchedEffect(subscriptionSnapshot, operationBusy) {
        if (!isUngrouped && subscriptionSnapshot != null && subscription == null && !operationBusy) {
            onNavigateBack()
        }
    }

    val editableSubscription = subscription?.takeIf { !isUngrouped && it.isLocalGroup() }
    val groupName = if (isUngrouped) stringResource(R.string.group_ungrouped) else subscription?.name.orEmpty()

    Scaffold(
        snackbarHost = { AppSnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = groupName.ifBlank { stringResource(R.string.edit_group) },
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onNavigateBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.action_go_back)
                        )
                    }
                },
                actions = {
                    if (editableSubscription != null) {
                        IconButton(onClick = { showRenameDialog = true }, enabled = !operationBusy) {
                            Icon(
                                Icons.Filled.Edit,
                                contentDescription = stringResource(R.string.rename_group)
                            )
                        }
                        IconButton(onClick = { showDeleteGroupDialog = true }, enabled = !operationBusy) {
                            Icon(
                                Icons.Filled.Delete,
                                contentDescription = stringResource(R.string.delete_group),
                                tint = MaterialTheme.colorScheme.error
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        }
    ) { innerPadding ->
        val layoutDirection = LocalLayoutDirection.current
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(
                    start = innerPadding.calculateStartPadding(layoutDirection),
                    top = innerPadding.calculateTopPadding(),
                    end = innerPadding.calculateEndPadding(layoutDirection)
                )
        ) {
            if (operationBusy) LinearProgressIndicator(Modifier.fillMaxWidth())
            if (nodes.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(bottom = innerPadding.calculateBottomPadding()),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = stringResource(R.string.group_empty_nodes),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(
                        start = 16.dp,
                        top = 8.dp,
                        end = 16.dp,
                        bottom = innerPadding.calculateBottomPadding() + 16.dp
                    ),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    if (subscription?.isLocalGroup() == false) {
                        item(key = "remote_hint") {
                            Text(
                                text = stringResource(R.string.remote_nodes_overwritten),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(start = 6.dp, bottom = 8.dp)
                            )
                        }
                    }
                    itemsIndexed(nodes, key = { _, it -> it.id }) { index, node ->
                        NodeRow(
                            node = node,
                            position = settingItemPosition(index, nodes.size),
                            onEdit = { onEditNode(node.id) },
                            onDelete = { deleteNodeTarget = node },
                            enabled = !operationBusy
                        )
                    }
                }
            }
        }
    }

    deleteNodeTarget?.let { node ->
        AppDialog(onDismissRequest = { deleteNodeTarget = null }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = stringResource(R.string.delete_node),
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = stringResource(
                        R.string.delete_node_confirm,
                        node.name.ifBlank { node.server }
                    ),
                    style = MaterialTheme.typography.bodyMedium
                )
                DialogActions {
                    TextButton(onClick = { deleteNodeTarget = null }) {
                        Text(stringResource(R.string.cancel))
                    }
                    TextButton(onClick = {
                        viewModel.deleteNode(node.id)
                        deleteNodeTarget = null
                    }) {
                        Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }

    if (showRenameDialog && editableSubscription != null) {
        RenameGroupDialog(
            initialName = editableSubscription.name,
            onDismiss = { showRenameDialog = false },
            onConfirm = { newName ->
                viewModel.renameLocalGroup(editableSubscription, newName)
                showRenameDialog = false
            }
        )
    }

    if (showDeleteGroupDialog && editableSubscription != null) {
        AppDialog(onDismissRequest = { showDeleteGroupDialog = false }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = stringResource(R.string.delete_group),
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = stringResource(
                        R.string.delete_local_group_confirm,
                        editableSubscription.name
                    ),
                    style = MaterialTheme.typography.bodyMedium
                )
                DialogActions {
                    TextButton(onClick = { showDeleteGroupDialog = false }) {
                        Text(stringResource(R.string.cancel))
                    }
                    TextButton(onClick = {
                        showDeleteGroupDialog = false
                        viewModel.deleteGroup(editableSubscription)
                    }) {
                        Text(stringResource(R.string.delete), color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }
}

@Composable
private fun NodeRow(
    node: ProxyNode,
    position: SettingItemPosition,
    onEdit: () -> Unit,
    onDelete: () -> Unit,
    enabled: Boolean
) {
    Card(
        onClick = onEdit,
        enabled = enabled,
        modifier = Modifier.fillMaxWidth(),
        shape = settingItemShape(position),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow
        )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = node.name.ifBlank { "${node.server}:${node.port}" },
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "${node.type.displayName()} · ${node.server}:${node.port}",
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontFeatureSettings = "tnum"
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Spacer(Modifier.width(8.dp))

            IconButton(onClick = onEdit, enabled = enabled) {
                Icon(
                    Icons.Filled.Edit,
                    contentDescription = stringResource(R.string.edit_node)
                )
            }
            IconButton(onClick = onDelete, enabled = enabled) {
                Icon(
                    Icons.Filled.Delete,
                    contentDescription = stringResource(R.string.delete_node),
                    tint = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}

@Composable
private fun RenameGroupDialog(
    initialName: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var name by remember(initialName) { mutableStateOf(initialName) }
    AppDialog(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = stringResource(R.string.rename_group),
                style = MaterialTheme.typography.titleMedium
            )
            OutlinedTextField(
                value = name,
                onValueChange = { name = it },
                label = { Text(stringResource(R.string.group_new_name_hint)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            DialogActions {
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.cancel))
                }
                TextButton(
                    onClick = { onConfirm(name.trim()) },
                    enabled = name.isNotBlank()
                ) {
                    Text(stringResource(R.string.save))
                }
            }
        }
    }
}
