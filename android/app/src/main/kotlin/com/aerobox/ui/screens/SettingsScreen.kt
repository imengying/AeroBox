package com.aerobox.ui.screens

import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Refresh
import com.aerobox.ui.icons.AppIcons
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.aerobox.viewmodel.AppViewModelFactory
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.core.net.toUri
import com.aerobox.BuildConfig
import com.aerobox.R
import com.aerobox.data.model.IPv6Mode
import com.aerobox.ui.components.AppDialog
import com.aerobox.ui.components.DialogActions
import com.aerobox.ui.components.AppSnackbarHost
import com.aerobox.ui.components.SectionHeader
import com.aerobox.ui.components.SettingItem
import com.aerobox.ui.components.SettingItemPosition
import com.aerobox.ui.components.SettingsGroup
import com.aerobox.utils.findComponentActivity
import com.aerobox.viewmodel.SettingsViewModel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(
    bottomBarPadding: Dp = 16.dp,
    onNavigateToSubscriptions: () -> Unit = {},
    onNavigateToPerAppProxy: () -> Unit = {},
    onNavigateToRouting: () -> Unit = {},
    onNavigateToLog: () -> Unit = {},
    onNavigateToConnections: () -> Unit = {},
    onNavigateToBackup: () -> Unit = {},
    onNavigateToLicense: () -> Unit = {},
    viewModel: SettingsViewModel = viewModel(
        factory = AppViewModelFactory,
        viewModelStoreOwner = requireNotNull(LocalView.current.context.findComponentActivity()) {
            "SettingsScreen requires a ComponentActivity"
        }
    )
) {
    val activity = requireNotNull(LocalView.current.context.findComponentActivity()) {
        "SettingsScreen requires a ComponentActivity"
    }
    val darkMode by viewModel.darkMode.collectAsStateWithLifecycle()
    val dynamicColor by viewModel.dynamicColor.collectAsStateWithLifecycle()
    val autoConnect by viewModel.autoConnect.collectAsStateWithLifecycle()
    val routingMode by viewModel.routingMode.collectAsStateWithLifecycle()
    val remoteDns by viewModel.remoteDns.collectAsStateWithLifecycle()
    val directDns by viewModel.directDns.collectAsStateWithLifecycle()
    val perAppProxyEnabled by viewModel.perAppProxyEnabled.collectAsStateWithLifecycle()
    val ipv6Mode by viewModel.ipv6Mode.collectAsStateWithLifecycle()
    val autoReconnect by viewModel.autoReconnect.collectAsStateWithLifecycle()
    val isCheckingAppUpdate by viewModel.isCheckingAppUpdate.collectAsStateWithLifecycle()
    val availableAppUpdate by viewModel.availableAppUpdate.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var showDnsDialog by remember { mutableStateOf(false) }

    LaunchedEffect(viewModel) {
        viewModel.uiMessage.collectLatest { message ->
            snackbarHostState.showSnackbar(message)
        }
    }

    val statusBarTop = WindowInsets.statusBars.asPaddingValues().calculateTopPadding()

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(
                start = 16.dp,
                top = statusBarTop + 12.dp,
                end = 16.dp,
                bottom = bottomBarPadding
            ),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            // ── Subscription ──
            item { SectionHeader(title = stringResource(R.string.settings_section_subscription)) }
            item {
                SettingsGroup {
                    SettingItem(
                        onClick = onNavigateToSubscriptions,
                        icon = { Icon(Icons.Filled.Refresh, contentDescription = null) },
                        title = stringResource(R.string.subscription_management),
                        trailing = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null) },
                        position = SettingItemPosition.TOP
                    )
                    SettingItem(
                        onClick = onNavigateToBackup,
                        icon = { Icon(com.aerobox.ui.icons.AppIcons.ContentCopy, contentDescription = null) },
                        title = stringResource(R.string.backup_title),
                        trailing = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null) },
                        position = SettingItemPosition.BOTTOM
                    )
                }
            }

            // ── Routing ──
            item { SectionHeader(title = stringResource(R.string.settings_section_routing)) }
            item {
                SettingsGroup {
                    SettingItem(
                        onClick = onNavigateToRouting,
                        icon = { Icon(AppIcons.Route, contentDescription = null) },
                        title = stringResource(R.string.settings_routing_title),
                        supporting = stringResource(routingMode.labelResId),
                        trailing = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null) },
                        position = SettingItemPosition.SINGLE
                    )
                }
            }

            // ── Per-App Proxy ──
            item { SectionHeader(title = stringResource(R.string.settings_section_per_app)) }
            item {
                SettingsGroup {
                    SettingItem(
                        icon = { Icon(AppIcons.Apps, contentDescription = null) },
                        title = stringResource(R.string.settings_per_app_enable),
                        trailing = {
                            Switch(
                                checked = perAppProxyEnabled,
                                onCheckedChange = { scope.launch { viewModel.setPerAppProxyEnabled(it) } }
                            )
                        },
                        position = if (perAppProxyEnabled) SettingItemPosition.TOP else SettingItemPosition.SINGLE
                    )
                    if (perAppProxyEnabled) {
                        SettingItem(
                            onClick = onNavigateToPerAppProxy,
                            icon = { Icon(AppIcons.Apps, contentDescription = null) },
                            title = stringResource(R.string.settings_per_app_config_title),
                            trailing = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null) },
                            position = SettingItemPosition.BOTTOM
                        )
                    }
                }
            }

            // ── Appearance ──
            item { SectionHeader(title = stringResource(R.string.appearance)) }
            item {
                var themeExpanded by remember { mutableStateOf(false) }
                val themeLabel = when (darkMode) {
                    "on" -> stringResource(R.string.settings_theme_dark)
                    "off" -> stringResource(R.string.settings_theme_light)
                    else -> stringResource(R.string.settings_theme_system)
                }
                SettingsGroup {
                    SettingItem(
                        icon = { Icon(AppIcons.ColorLens, contentDescription = null) },
                        title = stringResource(R.string.dynamic_color),
                        trailing = {
                            Switch(checked = dynamicColor, onCheckedChange = { scope.launch { viewModel.setDynamicColor(it) } })
                        },
                        position = SettingItemPosition.TOP
                    )
                    SettingItem(
                        onClick = { themeExpanded = true },
                        icon = { Icon(AppIcons.DarkMode, contentDescription = null) },
                        title = stringResource(R.string.dark_mode),
                        supporting = themeLabel,
                        trailing = {
                            Box {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                androidx.compose.material3.DropdownMenu(
                                    expanded = themeExpanded,
                                    onDismissRequest = { themeExpanded = false },
                                    modifier = Modifier.width(IntrinsicSize.Min)
                                ) {
                                    androidx.compose.material3.DropdownMenuItem(
                                        text = {
                                            Text(
                                                text = stringResource(R.string.settings_theme_system),
                                                style = MaterialTheme.typography.labelLarge
                                            )
                                        },
                                        onClick = { scope.launch { viewModel.setDarkMode("system") }; themeExpanded = false },
                                        contentPadding = PaddingValues(horizontal = 16.dp)
                                    )
                                    androidx.compose.material3.DropdownMenuItem(
                                        text = {
                                            Text(
                                                text = stringResource(R.string.settings_theme_dark),
                                                style = MaterialTheme.typography.labelLarge
                                            )
                                        },
                                        onClick = { scope.launch { viewModel.setDarkMode("on") }; themeExpanded = false },
                                        contentPadding = PaddingValues(horizontal = 16.dp)
                                    )
                                    androidx.compose.material3.DropdownMenuItem(
                                        text = {
                                            Text(
                                                text = stringResource(R.string.settings_theme_light),
                                                style = MaterialTheme.typography.labelLarge
                                            )
                                        },
                                        onClick = { scope.launch { viewModel.setDarkMode("off") }; themeExpanded = false },
                                        contentPadding = PaddingValues(horizontal = 16.dp)
                                    )
                                }
                            }
                        },
                        position = SettingItemPosition.BOTTOM
                    )
                }
            }

            // ── DNS ──
            item { SectionHeader(title = stringResource(R.string.settings_section_dns)) }
            item {
                SettingsGroup {
                    SettingItem(
                        onClick = { showDnsDialog = true },
                        icon = { Icon(AppIcons.Dns, contentDescription = null) },
                        title = stringResource(R.string.settings_dns_server),
                        trailing = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null) },
                        position = SettingItemPosition.SINGLE
                    )
                }
            }

            // ── Connection settings ──
            item { SectionHeader(title = stringResource(R.string.connection_settings)) }
            item {
                SettingsGroup {
                    SettingItem(
                        onClick = onNavigateToConnections,
                        icon = { Icon(AppIcons.Route, contentDescription = null) },
                        title = stringResource(R.string.connections_title),
                        trailing = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null) },
                        position = SettingItemPosition.TOP
                    )
                    SettingItem(
                        icon = { Icon(AppIcons.Power, contentDescription = null) },
                        title = stringResource(R.string.auto_connect),
                        supporting = stringResource(R.string.settings_auto_connect_summary),
                        trailing = {
                            Switch(checked = autoConnect, onCheckedChange = { scope.launch { viewModel.setAutoConnect(it) } })
                        },
                        position = SettingItemPosition.MIDDLE
                    )
                    SettingItem(
                        icon = { Icon(AppIcons.Public, contentDescription = null) },
                        title = stringResource(R.string.enable_ipv6),
                        trailing = {
                            Switch(
                                checked = ipv6Mode == IPv6Mode.ENABLE,
                                onCheckedChange = { enabled ->
                                    scope.launch {
                                        viewModel.setIPv6Mode(if (enabled) IPv6Mode.ENABLE else IPv6Mode.DISABLE)
                                    }
                                }
                            )
                        },
                        position = SettingItemPosition.MIDDLE
                    )
                    SettingItem(
                        icon = { Icon(AppIcons.Autorenew, contentDescription = null) },
                        title = stringResource(R.string.settings_auto_reconnect),
                        trailing = {
                            Switch(checked = autoReconnect, onCheckedChange = { scope.launch { viewModel.setAutoReconnect(it) } })
                        },
                        position = SettingItemPosition.BOTTOM
                    )
                }
            }

            // ── About ──
            item { SectionHeader(title = stringResource(R.string.about)) }
            item {
                SettingsGroup {
                    SettingItem(
                        onClick = onNavigateToLog,
                        icon = { Icon(AppIcons.Description, contentDescription = null) },
                        title = stringResource(R.string.settings_log),
                        trailing = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null) },
                        position = SettingItemPosition.TOP
                    )
                    SettingItem(
                        onClick = { viewModel.checkForAppUpdate() },
                        enabled = !isCheckingAppUpdate,
                        icon = { Icon(Icons.Filled.Info, contentDescription = null) },
                        title = stringResource(R.string.version),
                        supporting = BuildConfig.VERSION_NAME,
                        trailing = {
                            if (isCheckingAppUpdate) {
                                CircularProgressIndicator(
                                    modifier = Modifier
                                        .width(20.dp)
                                        .height(20.dp),
                                    strokeWidth = 2.dp
                                )
                            }
                        },
                        position = SettingItemPosition.MIDDLE
                    )
                    SettingItem(
                        onClick = onNavigateToLicense,
                        icon = { Icon(AppIcons.Description, contentDescription = null) },
                        title = stringResource(R.string.open_source_licenses),
                        supporting = stringResource(R.string.settings_about_supporting),
                        trailing = { Icon(Icons.AutoMirrored.Filled.KeyboardArrowRight, contentDescription = null) },
                        position = SettingItemPosition.BOTTOM
                    )
                }
            }
        }

        AppSnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = (bottomBarPadding - 16.dp).coerceAtLeast(0.dp))
        )
    }

    availableAppUpdate?.let { update ->
        AppUpdateDialog(
            currentVersion = update.currentVersion,
            latestVersion = update.latestVersion,
            onDismiss = viewModel::dismissAppUpdateDialog,
            onOpenRelease = {
                viewModel.dismissAppUpdateDialog()
                if (update.releaseUrl.startsWith("https://github.com/imengying/AeroBox/releases/")) {
                    try {
                        activity.startActivity(
                            Intent(Intent.ACTION_VIEW, update.releaseUrl.toUri())
                        )
                    } catch (_: Throwable) {
                    }
                }
            }
        )
    }

    // DNS dialog
    if (showDnsDialog) {
        DnsSettingsDialog(
            remoteDns = remoteDns,
            directDns = directDns,
            onDismiss = { showDnsDialog = false },
            onReset = {
                scope.launch {
                    viewModel.resetDnsServers()
                }
                showDnsDialog = false
            },
            onConfirm = { remote, direct ->
                scope.launch {
                    viewModel.setDnsServers(remote, direct)
                }
                showDnsDialog = false
            }
        )
    }
}

@Composable
private fun AppUpdateDialog(
    currentVersion: String,
    latestVersion: String,
    onDismiss: () -> Unit,
    onOpenRelease: () -> Unit
) {
    AppDialog(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 24.dp, top = 24.dp, end = 24.dp, bottom = 16.dp)
        ) {
            Text(
                text = stringResource(R.string.app_update_available_title),
                style = MaterialTheme.typography.headlineSmall
            )
            Spacer(Modifier.height(16.dp))
            Text(
                text = stringResource(
                    R.string.app_update_available_message,
                    currentVersion,
                    latestVersion
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(24.dp))
            DialogActions {
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.cancel))
                }
                TextButton(onClick = onOpenRelease) {
                    Text(stringResource(R.string.app_update_open_release))
                }
            }
        }
    }
}

@Composable
private fun DnsSettingsDialog(
    remoteDns: String,
    directDns: String,
    onDismiss: () -> Unit,
    onReset: () -> Unit,
    onConfirm: (remote: String, direct: String) -> Unit
) {
    var remote by remember { mutableStateOf(remoteDns) }
    var direct by remember { mutableStateOf(directDns) }

    AppDialog(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 24.dp, top = 24.dp, end = 24.dp, bottom = 16.dp)
        ) {
            Text(
                text = stringResource(R.string.dns_dialog_title),
                style = MaterialTheme.typography.headlineSmall
            )
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = remote,
                textStyle = LocalTextStyle.current.copy(textDirection = TextDirection.Ltr, textAlign = TextAlign.Left),
                onValueChange = { remote = it },
                label = { Text(stringResource(R.string.dns_label_remote)) },
                supportingText = { Text(stringResource(R.string.dns_dialog_remote_example)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                value = direct,
                textStyle = LocalTextStyle.current.copy(textDirection = TextDirection.Ltr, textAlign = TextAlign.Left),
                onValueChange = { direct = it },
                label = { Text(stringResource(R.string.dns_label_direct)) },
                supportingText = { Text(stringResource(R.string.dns_dialog_direct_example)) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(Modifier.height(24.dp))
            DialogActions {
                TextButton(onClick = onReset) {
                    Text(stringResource(R.string.dns_dialog_reset))
                }
                TextButton(onClick = onDismiss) {
                    Text(stringResource(R.string.cancel))
                }
                TextButton(
                    onClick = { onConfirm(remote.trim(), direct.trim()) },
                    enabled = remote.isNotBlank() && direct.isNotBlank()
                ) {
                    Text(stringResource(R.string.confirm))
                }
            }
        }
    }
}
