package com.aerobox.ui.screens

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aerobox.viewmodel.AppViewModelFactory
import androidx.lifecycle.viewmodel.compose.viewModel
import com.aerobox.R
import com.aerobox.data.model.Subscription
import com.aerobox.data.model.isLocalGroup
import com.aerobox.imports.ExternalImportParser
import com.aerobox.imports.ExternalImportRequest
import com.aerobox.ui.components.AppSnackbarHost
import com.aerobox.ui.components.GroupPickerDialog
import com.aerobox.ui.components.AppDialog
import com.aerobox.ui.components.DialogActions
import com.aerobox.ui.scanner.AeroBoxQrCaptureActivity
import com.aerobox.viewmodel.SubscriptionViewModel
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SubscriptionScreen(
    onNavigateBack: () -> Unit,
    onNavigateToGroupNodes: (Long) -> Unit = {},
    pendingExternalImport: ExternalImportRequest? = null,
    onExternalImportHandled: (Long) -> Unit = {},
    viewModel: SubscriptionViewModel = viewModel(factory = AppViewModelFactory)
) {
    val context = LocalContext.current
    val subscriptions by viewModel.subscriptions.collectAsStateWithLifecycle()
    val localGroups by viewModel.localGroups.collectAsStateWithLifecycle()
    val ungroupedNodeCount by viewModel.ungroupedNodeCount.collectAsStateWithLifecycle()
    val isLoading by viewModel.isLoading.collectAsStateWithLifecycle()
    val pendingImport by viewModel.pendingImport.collectAsStateWithLifecycle()
    val pendingSubscriptionLink by viewModel.pendingSubscriptionLink.collectAsStateWithLifecycle()
    var showImportMenu by remember { mutableStateOf(false) }
    var showAddSubscriptionDialog by remember { mutableStateOf(false) }
    var showAddNodeDialog by remember { mutableStateOf(false) }
    var editTarget by remember { mutableStateOf<Subscription?>(null) }
    var deleteTarget by remember { mutableStateOf<Subscription?>(null) }
    val snackbarHostState = remember { SnackbarHostState() }
    val coroutineScope = rememberCoroutineScope()
    val listState = rememberLazyListState()
    val cameraPermissionRequired = stringResource(R.string.scan_qr_permission_required)
    val qrScanPrompt = stringResource(R.string.qr_scan_prompt)
    var orderedSubscriptions by remember { mutableStateOf(subscriptions) }
    var draggingSubscriptionId by remember { mutableStateOf<Long?>(null) }
    var draggingOffsetY by remember { mutableFloatStateOf(0f) }
    val qrScanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val importRequest = ExternalImportParser.fromText(result.contents)
        if (importRequest != null) {
            viewModel.importExternalSource(
                source = importRequest.source,
                nameHint = importRequest.suggestedName.orEmpty()
            )
        } else if (!result.contents.isNullOrBlank()) {
            viewModel.importExternalSource(
                source = result.contents,
                nameHint = ""
            )
        }
    }
    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) {
            qrScanLauncher.launch(buildQrScanOptions(qrScanPrompt))
        } else {
            coroutineScope.launch {
                snackbarHostState.showSnackbar(cameraPermissionRequired)
            }
        }
    }
    val localFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        uri?.let(viewModel::importLocalFile)
    }
    val refreshRotation = if (isLoading) {
        val transition = rememberInfiniteTransition(label = "subscription_refresh")
        val rotation by transition.animateFloat(
            initialValue = 0f,
            targetValue = 360f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 900, easing = LinearEasing),
                repeatMode = RepeatMode.Restart
            ),
            label = "subscription_refresh_rotation"
        )
        rotation
    } else {
        0f
    }

    LaunchedEffect(viewModel) {
        viewModel.uiMessage.collectLatest { message ->
            snackbarHostState.showSnackbar(message)
        }
    }

    LaunchedEffect(pendingExternalImport?.id) {
        pendingExternalImport?.let { request ->
            viewModel.importExternalSource(
                source = request.source,
                nameHint = request.suggestedName.orEmpty()
            )
            onExternalImportHandled(request.id)
        }
    }


    LaunchedEffect(subscriptions) {
        if (draggingSubscriptionId == null) {
            orderedSubscriptions = subscriptions
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.subscription_management)) },
                navigationIcon = {
                    IconButton(onClick = onNavigateBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.action_go_back)
                        )
                    }
                },
                actions = {
                    IconButton(
                        onClick = { viewModel.updateAllSubscriptions() },
                        enabled = !isLoading
                    ) {
                        Icon(
                            Icons.Filled.Refresh,
                            contentDescription = stringResource(R.string.refresh),
                            modifier = Modifier.graphicsLayer {
                                rotationZ = refreshRotation
                            }
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        },
        snackbarHost = { AppSnackbarHost(hostState = snackbarHostState) },
        floatingActionButton = {
            Box {
                val openQrImport = {
                    showImportMenu = false
                    val hasCameraPermission = context.checkSelfPermission(Manifest.permission.CAMERA) ==
                        PackageManager.PERMISSION_GRANTED
                    if (hasCameraPermission) {
                        qrScanLauncher.launch(buildQrScanOptions(qrScanPrompt))
                    } else {
                        cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                    }
                }
                val openLocalImport = {
                    showImportMenu = false
                    localFileLauncher.launch(arrayOf("*/*"))
                }
                DropdownMenu(
                    expanded = showImportMenu,
                    onDismissRequest = { showImportMenu = false }
                ) {
                    DropdownMenuItem(
                        text = {
                            Text(
                                text = stringResource(R.string.add_via_subscription_link),
                                modifier = Modifier.fillMaxWidth(),
                                textAlign = TextAlign.Center
                            )
                        },
                        onClick = {
                            showImportMenu = false
                            showAddSubscriptionDialog = true
                        }
                    )
                    DropdownMenuItem(
                        text = {
                            Text(
                                text = stringResource(R.string.add_via_nodes),
                                modifier = Modifier.fillMaxWidth(),
                                textAlign = TextAlign.Center
                            )
                        },
                        onClick = {
                            showImportMenu = false
                            showAddNodeDialog = true
                        }
                    )
                    DropdownMenuItem(
                        text = {
                            Text(
                                text = stringResource(R.string.scan_qr),
                                modifier = Modifier.fillMaxWidth(),
                                textAlign = TextAlign.Center
                            )
                        },
                        onClick = openQrImport
                    )
                    DropdownMenuItem(
                        text = {
                            Text(
                                text = stringResource(R.string.add_via_local_file),
                                modifier = Modifier.fillMaxWidth(),
                                textAlign = TextAlign.Center
                            )
                        },
                        onClick = openLocalImport
                    )
                }
                FloatingActionButton(onClick = { showImportMenu = !showImportMenu }) {
                    Icon(Icons.Filled.Add, contentDescription = stringResource(R.string.add_subscription))
                }
            }
        }
    ) { innerPadding ->
        val hasContent = subscriptions.isNotEmpty() || ungroupedNodeCount > 0
        if (!hasContent) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
                contentAlignment = Alignment.Center
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    if (isLoading) {
                        CircularProgressIndicator()
                        Spacer(Modifier.height(12.dp))
                        Text(
                            text = stringResource(R.string.subscription_loading),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        Text(
                            text = stringResource(R.string.no_subscription),
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = stringResource(R.string.hint_add_subscription),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.outline
                        )
                    }
                }
            }
        } else {
            val layoutDirection = LocalLayoutDirection.current
            LazyColumn(
                state = listState,
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(
                    start = innerPadding.calculateStartPadding(layoutDirection) + 16.dp,
                    top = innerPadding.calculateTopPadding() + 8.dp,
                    end = innerPadding.calculateEndPadding(layoutDirection) + 16.dp,
                    bottom = innerPadding.calculateBottomPadding() + 88.dp
                ),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                // Virtual "未分组" card — shown when there are nodes with subscriptionId = 0
                if (ungroupedNodeCount > 0) {
                    item(key = "ungrouped") {
                        UngroupedCard(
                            nodeCount = ungroupedNodeCount,
                            onClick = { onNavigateToGroupNodes(0L) }
                        )
                    }
                }

                items(orderedSubscriptions, key = { it.id }) { subscription ->
                    SubscriptionItem(
                        subscription = subscription,
                        onOpen = { onNavigateToGroupNodes(subscription.id) },
                        onEdit = { editTarget = subscription },
                        onUpdate = { viewModel.updateSubscription(subscription) },
                        onDelete = { deleteTarget = subscription },
                        isLoading = isLoading,
                        isDragging = draggingSubscriptionId == subscription.id,
                        draggingOffsetY = if (draggingSubscriptionId == subscription.id) draggingOffsetY else 0f,
                        onMove = { dragAmount ->
                            if (!isLoading) {
                                val currentId = draggingSubscriptionId ?: subscription.id
                                if (draggingSubscriptionId == null) {
                                    draggingSubscriptionId = currentId
                                }
                                draggingOffsetY += dragAmount
                                val visibleItems = listState.layoutInfo.visibleItemsInfo
                                val currentItem = visibleItems.firstOrNull { it.key == currentId }
                                val currentIndex = orderedSubscriptions.indexOfFirst { it.id == currentId }
                                if (currentItem != null && currentIndex >= 0) {
                                    val currentCenter = currentItem.offset + draggingOffsetY + currentItem.size / 2f
                                    val targetItem = visibleItems
                                        .filter { it.key != currentId }
                                        .firstOrNull { item ->
                                            currentCenter in item.offset.toFloat()..(item.offset + item.size).toFloat()
                                        }
                                    if (targetItem != null) {
                                        val targetIndex = orderedSubscriptions.indexOfFirst { it.id == targetItem.key }
                                        if (targetIndex >= 0 && targetIndex != currentIndex) {
                                            val mutable = orderedSubscriptions.toMutableList()
                                            val moved = mutable.removeAt(currentIndex)
                                            mutable.add(targetIndex, moved)
                                            orderedSubscriptions = mutable
                                            draggingOffsetY += currentItem.offset - targetItem.offset
                                        }
                                    }
                                }
                            }
                        },
                        onDragStart = {
                            if (!isLoading) {
                                draggingSubscriptionId = subscription.id
                                draggingOffsetY = 0f
                            }
                        },
                        onDragEnd = {
                            if (draggingSubscriptionId != null) {
                                viewModel.reorderSubscriptions(orderedSubscriptions)
                            }
                            draggingSubscriptionId = null
                            draggingOffsetY = 0f
                        },
                        onDragCancel = {
                            draggingSubscriptionId = null
                            draggingOffsetY = 0f
                            orderedSubscriptions = subscriptions
                        }
                    )
                }
            }
        }
    }

    // Add subscription dialog
    if (showAddSubscriptionDialog) {
        SubscriptionEditorDialog(
            title = stringResource(R.string.add_subscription),
            confirmText = stringResource(R.string.add),
            onDismiss = { showAddSubscriptionDialog = false },
            onConfirm = { name, url, autoUpdate, updateInterval ->
                viewModel.addSubscription(
                    name = name,
                    url = url,
                    autoUpdate = autoUpdate,
                    updateInterval = updateInterval
                )
            }
        )
    }

    if (showAddNodeDialog) {
        NodeImportDialog(
            localGroups = localGroups,
            onDismiss = { showAddNodeDialog = false },
            onConfirm = { content, target ->
                viewModel.importNodeContent(source = content, target = target)
                showAddNodeDialog = false
            }
        )
    }

    pendingImport?.let { pending ->
        GroupPickerDialog(
            nodeCount = pending.nodeCount,
            suggestedName = pending.suggestedName,
            localGroups = localGroups,
            onConfirm = { target -> viewModel.confirmPendingImport(target) },
            onDismiss = { viewModel.cancelPendingImport() }
        )
    }

    pendingSubscriptionLink?.let { link ->
        key(link) {
            SubscriptionEditorDialog(
                title = stringResource(R.string.add_subscription),
                confirmText = stringResource(R.string.add),
                initialName = link.suggestedName,
                initialUrl = link.url,
                initialAutoUpdate = link.autoUpdate,
                initialUpdateInterval = link.updateInterval,
                onDismiss = { viewModel.cancelPendingSubscriptionLink(link) },
                onConfirm = { name, url, autoUpdate, updateInterval ->
                    viewModel.addSubscription(
                        name = name,
                        url = url,
                        autoUpdate = autoUpdate,
                        updateInterval = updateInterval
                    )
                }
            )
        }
    }

    editTarget?.let { subscription ->
        SubscriptionEditorDialog(
            title = stringResource(
                if (subscription.isLocalGroup()) R.string.edit_group else R.string.edit_subscription
            ),
            confirmText = stringResource(R.string.save),
            isLocalGroup = subscription.isLocalGroup(),
            initialName = subscription.name,
            initialUrl = subscription.url,
            initialAutoUpdate = subscription.autoUpdate,
            initialUpdateInterval = subscription.updateInterval,
            onDismiss = { editTarget = null },
            onConfirm = { name, url, autoUpdate, updateInterval ->
                viewModel.editSubscription(
                    subscription = subscription,
                    name = name,
                    url = url,
                    autoUpdate = autoUpdate,
                    updateInterval = updateInterval
                )
            }
        )
    }

    // Delete confirmation dialog
    deleteTarget?.let { subscription ->
        val isLocal = subscription.isLocalGroup()
        val deleteTitle = stringResource(
            if (isLocal) R.string.delete_group else R.string.delete_subscription
        )
        val deleteMessage = stringResource(
            if (isLocal) R.string.delete_local_group_confirm else R.string.delete_subscription_confirm,
            subscription.name
        )
        val deleteText = stringResource(R.string.delete)
        val cancelText = stringResource(R.string.cancel)
        AppDialog(onDismissRequest = { deleteTarget = null }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = deleteTitle,
                    style = MaterialTheme.typography.titleMedium
                )
                Text(
                    text = deleteMessage,
                    style = MaterialTheme.typography.bodyMedium
                )
                DialogActions {
                    TextButton(onClick = { deleteTarget = null }) {
                        Text(cancelText)
                    }
                    TextButton(onClick = {
                        viewModel.deleteSubscription(subscription)
                        deleteTarget = null
                    }) {
                        Text(deleteText, color = MaterialTheme.colorScheme.error)
                    }
                }
            }
        }
    }
}

private fun buildQrScanOptions(prompt: String): ScanOptions {
    return ScanOptions().apply {
        setCaptureActivity(AeroBoxQrCaptureActivity::class.java)
        setPrompt(prompt)
        setDesiredBarcodeFormats(ScanOptions.QR_CODE)
        setBeepEnabled(false)
        setOrientationLocked(false)
    }
}
