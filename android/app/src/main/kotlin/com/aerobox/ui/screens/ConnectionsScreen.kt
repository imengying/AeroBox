package com.aerobox.ui.screens

import android.os.PowerManager
import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import com.aerobox.R
import com.aerobox.core.native.TrackedConnection
import com.aerobox.service.AeroBoxVpnService
import com.aerobox.service.VpnStateManager
import com.aerobox.ui.components.AppSnackbarHost
import com.aerobox.ui.components.SettingItemPosition
import com.aerobox.ui.components.settingItemPosition
import com.aerobox.ui.components.settingItemShape
import com.aerobox.utils.NetworkUtils
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionsScreen(onNavigateBack: () -> Unit) {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val layoutDirection = LocalLayoutDirection.current
    val operationFailed by rememberUpdatedState(stringResource(R.string.operation_failed))
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val vpnState by VpnStateManager.vpnState.collectAsStateWithLifecycle()
    val session = vpnState.generation.takeIf { vpnState.isConnected }
    var connections by remember(session) { mutableStateOf(emptyList<TrackedConnection>()) }
    var processLabels by remember { mutableStateOf<Map<String, String>>(emptyMap()) }
    var error by remember(session) { mutableStateOf<String?>(null) }
    var searchVisible by rememberSaveable { mutableStateOf(false) }
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var expandedId by remember(session) { mutableStateOf<String?>(null) }
    var closingAll by remember(session) { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val snackbar = remember { SnackbarHostState() }

    LaunchedEffect(lifecycle, session) {
        if (session == null) return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            try {
                val power = context.getSystemService(PowerManager::class.java)
                while (isActive) {
                    if (power.isInteractive) {
                        try {
                            connections = AeroBoxVpnService.connectionSnapshot()
                            error = null
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: Exception) {
                            connections = emptyList()
                            expandedId = null
                            error = e.message ?: operationFailed
                        }
                    }
                    delay(1_000)
                }
            } finally {
                connections = emptyList()
            }
        }
    }

    LaunchedEffect(connections) {
        val missing = connections
            .asSequence()
            .map { it.process }
            .filter { it.isNotBlank() && it !in processLabels }
            .distinct()
            .toList()
        if (missing.isNotEmpty()) {
            val resolved = withContext(Dispatchers.IO) {
                val pm = context.packageManager
                missing.associateWith { pkg ->
                    runCatching {
                        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
                    }.getOrDefault(pkg)
                }
            }
            processLabels = processLabels + resolved
        }
    }

    val proxyLabel = stringResource(R.string.routing_custom_rule_action_proxy)
    val directLabel = stringResource(R.string.routing_custom_rule_action_direct)
    val rejectLabel = stringResource(R.string.routing_custom_rule_action_reject)

    val filteredConnections = remember(connections, searchQuery, processLabels, proxyLabel, directLabel, rejectLabel) {
        val keyword = searchQuery.trim()
        if (keyword.isBlank()) {
            connections
        } else {
            connections.filter { row ->
                val appLabel = processLabels[row.process].orEmpty()
                val outboundText = localizedOutboundLabel(row.outbound, proxyLabel, directLabel, rejectLabel)
                row.domain.contains(keyword, ignoreCase = true) ||
                    row.source.contains(keyword, ignoreCase = true) ||
                    row.destination.contains(keyword, ignoreCase = true) ||
                    row.process.contains(keyword, ignoreCase = true) ||
                    appLabel.contains(keyword, ignoreCase = true) ||
                    row.outbound.contains(keyword, ignoreCase = true) ||
                    outboundText.contains(keyword, ignoreCase = true) ||
                    row.network.contains(keyword, ignoreCase = true)
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.connections_title)) },
                navigationIcon = {
                    IconButton(onClick = onNavigateBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.action_go_back)
                        )
                    }
                },
                actions = {
                    if (connections.isNotEmpty() || searchVisible) {
                        IconButton(onClick = {
                            searchVisible = !searchVisible
                            if (!searchVisible) searchQuery = ""
                        }) {
                            Icon(
                                imageVector = if (searchVisible) Icons.Filled.Close else Icons.Filled.Search,
                                contentDescription = stringResource(
                                    if (searchVisible) R.string.action_clear_search else R.string.connections_search_hint
                                )
                            )
                        }
                    }
                    if (session != null && connections.isNotEmpty()) {
                        IconButton(
                            enabled = !closingAll,
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                scope.launch {
                                    closingAll = true
                                    try {
                                        AeroBoxVpnService.closeAllTrackedConnections(session)
                                        connections = emptyList()
                                        expandedId = null
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        snackbar.showSnackbar(e.message ?: operationFailed)
                                    } finally {
                                        closingAll = false
                                    }
                                }
                            }
                        ) {
                            Icon(
                                Icons.Filled.Delete,
                                contentDescription = stringResource(R.string.connections_close_all)
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                )
            )
        },
        snackbarHost = { AppSnackbarHost(snackbar) }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(
                    start = innerPadding.calculateStartPadding(layoutDirection),
                    top = innerPadding.calculateTopPadding(),
                    end = innerPadding.calculateEndPadding(layoutDirection)
                )
        ) {
            AnimatedVisibility(visible = searchVisible) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 8.dp),
                    placeholder = { Text(stringResource(R.string.connections_search_hint)) },
                    leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(
                                    Icons.Filled.Close,
                                    contentDescription = stringResource(R.string.action_clear_search)
                                )
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        unfocusedBorderColor = MaterialTheme.colorScheme.outlineVariant
                    )
                )
            }

            error?.let { errorMessage ->
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.errorContainer
                ) {
                    Text(
                        text = errorMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
                    )
                }
            }

            if (filteredConnections.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(bottom = innerPadding.calculateBottomPadding()),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = stringResource(
                            if (connections.isEmpty()) R.string.connections_empty else R.string.connections_no_match
                        ),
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
                    itemsIndexed(filteredConnections, key = { _, it -> it.id }) { index, row ->
                        val appLabel = processLabels[row.process] ?: row.process
                        ConnectionRowCard(
                            row = row,
                            appLabel = appLabel,
                            outboundLabel = localizedOutboundLabel(
                                row.outbound,
                                proxyLabel,
                                directLabel,
                                rejectLabel
                            ),
                            position = settingItemPosition(index, filteredConnections.size),
                            expanded = expandedId == row.id,
                            onToggleExpand = {
                                expandedId = if (expandedId == row.id) null else row.id
                            },
                            onClose = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                scope.launch {
                                    try {
                                        AeroBoxVpnService.closeTrackedConnection(row.id)
                                        connections = connections.filterNot { it.id == row.id }
                                        if (expandedId == row.id) expandedId = null
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (e: Exception) {
                                        snackbar.showSnackbar(e.message ?: operationFailed)
                                    }
                                }
                            }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ConnectionRowCard(
    row: TrackedConnection,
    appLabel: String,
    outboundLabel: String,
    position: SettingItemPosition,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    onClose: () -> Unit
) {
    val hostTitle = row.domain.ifBlank { row.destination }
    val metaLine = remember(row.network, appLabel) {
        buildList {
            if (row.network.isNotBlank()) add(row.network.uppercase(Locale.US))
            if (appLabel.isNotBlank()) add(appLabel)
        }.joinToString(" · ")
    }
    val extraDetail = remember(row.domain, row.destination, row.rule) {
        buildList {
            if (row.domain.isNotBlank() && row.destination.isNotBlank() && row.destination != row.domain) {
                add(row.destination)
            }
            if (row.rule.isNotBlank()) {
                add(row.rule)
            }
        }.joinToString(" · ")
    }
    val hasExtra = extraDetail.isNotEmpty()

    Surface(
        onClick = { if (hasExtra) onToggleExpand() },
        modifier = Modifier.fillMaxWidth(),
        shape = settingItemShape(position),
        color = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 16.dp, top = 12.dp, end = 8.dp, bottom = 12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = hostTitle,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                if (outboundLabel.isNotBlank()) {
                    Spacer(Modifier.width(8.dp))
                    OutboundBadge(rawOutbound = row.outbound, label = outboundLabel)
                }
                Spacer(Modifier.width(4.dp))
                IconButton(
                    onClick = onClose,
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Close,
                        contentDescription = stringResource(R.string.close_connection),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(18.dp)
                    )
                }
            }

            Spacer(Modifier.height(4.dp))

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(end = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = metaLine,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(12.dp))
                Text(
                    text = "↑ ${NetworkUtils.formatBytes(row.upload)}  ↓ ${NetworkUtils.formatBytes(row.download)}",
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontFeatureSettings = "tnum"
                    ),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1
                )
            }

            AnimatedVisibility(visible = expanded && hasExtra) {
                Text(
                    text = extraDetail,
                    style = MaterialTheme.typography.bodySmall.copy(
                        fontFeatureSettings = "tnum"
                    ),
                    color = MaterialTheme.colorScheme.outline,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(top = 6.dp, end = 8.dp)
                )
            }
        }
    }
}

@Composable
private fun OutboundBadge(rawOutbound: String, label: String) {
    val normalized = rawOutbound.lowercase(Locale.US)
    val containerColor = when (normalized) {
        "proxy" -> MaterialTheme.colorScheme.primaryContainer
        "direct" -> MaterialTheme.colorScheme.secondaryContainer
        "reject", "block" -> MaterialTheme.colorScheme.errorContainer
        else -> MaterialTheme.colorScheme.surfaceContainerHighest
    }
    val contentColor = when (normalized) {
        "proxy" -> MaterialTheme.colorScheme.onPrimaryContainer
        "direct" -> MaterialTheme.colorScheme.onSecondaryContainer
        "reject", "block" -> MaterialTheme.colorScheme.onErrorContainer
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Surface(
        shape = CircleShape,
        color = containerColor
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = contentColor,
            maxLines = 1,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
        )
    }
}

private fun localizedOutboundLabel(
    rawOutbound: String,
    proxyLabel: String,
    directLabel: String,
    rejectLabel: String
): String = when (rawOutbound.lowercase(Locale.US)) {
    "proxy" -> proxyLabel
    "direct" -> directLabel
    "reject", "block" -> rejectLabel
    else -> rawOutbound
}
