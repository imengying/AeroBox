package com.aerobox.ui.navigation

import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.nestedscroll.NestedScrollConnection
import androidx.compose.ui.input.nestedscroll.NestedScrollSource
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.aerobox.R
import com.aerobox.imports.ExternalImportRequest
import com.aerobox.ui.screens.BackupScreen
import com.aerobox.ui.screens.ConnectionsScreen
import com.aerobox.ui.screens.GroupNodesScreen
import com.aerobox.ui.screens.HomeScreen
import com.aerobox.ui.screens.LicenseScreen
import com.aerobox.ui.screens.LogScreen
import com.aerobox.ui.screens.NodeEditScreen
import com.aerobox.ui.screens.PerAppProxyScreen
import com.aerobox.ui.screens.RoutingSettingsScreen
import com.aerobox.ui.screens.SettingsScreen
import com.aerobox.ui.screens.SubscriptionScreen
import kotlinx.coroutines.launch
import kotlin.math.roundToInt

private data class BottomNavItem(
    val selectedIcon: androidx.compose.ui.graphics.vector.ImageVector,
    val unselectedIcon: androidx.compose.ui.graphics.vector.ImageVector,
    val label: Int
)

private val bottomNavItems = listOf(
    BottomNavItem(
        selectedIcon = Icons.Filled.Home,
        unselectedIcon = Icons.Outlined.Home,
        label = R.string.home
    ),
    BottomNavItem(
        selectedIcon = Icons.Filled.Settings,
        unselectedIcon = Icons.Outlined.Settings,
        label = R.string.settings
    )
)

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun AppNavigation(
    pendingExternalImport: ExternalImportRequest? = null,
    onExternalImportHandled: (Long) -> Unit = {}
) {
    val navController = rememberNavController()

    val slideDuration = 300

    LaunchedEffect(pendingExternalImport?.id) {
        if (pendingExternalImport != null) {
            navController.navigate("subscriptions") {
                launchSingleTop = true
            }
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        NavHost(
            navController = navController,
            startDestination = "main",
            enterTransition = {
                slideIntoContainer(
                    AnimatedContentTransitionScope.SlideDirection.Start, 
                    tween(slideDuration)
                ) + fadeIn(tween(slideDuration))
            },
            exitTransition = {
                slideOutOfContainer(
                    AnimatedContentTransitionScope.SlideDirection.Start, 
                    tween(slideDuration)
                ) + fadeOut(tween(slideDuration))
            },
            popEnterTransition = {
                slideIntoContainer(
                    AnimatedContentTransitionScope.SlideDirection.End, 
                    tween(slideDuration)
                ) + fadeIn(tween(slideDuration))
            },
            popExitTransition = {
                slideOutOfContainer(
                    AnimatedContentTransitionScope.SlideDirection.End, 
                    tween(slideDuration)
                ) + fadeOut(tween(slideDuration))
            }
        ) {
            composable(
                "main",
                enterTransition = { fadeIn(tween(500)) },
                exitTransition = { fadeOut(tween(500)) },
                popEnterTransition = { fadeIn(tween(500)) }
            ) {
                MainScreen(
                    onNavigateToSubscriptions = {
                        navController.navigate("subscriptions") { launchSingleTop = true }
                    },
                    onNavigateToPerAppProxy = {
                        navController.navigate("per_app_proxy") { launchSingleTop = true }
                    },
                    onNavigateToRouting = {
                        navController.navigate("routing") { launchSingleTop = true }
                    },
                    onNavigateToLog = {
                        navController.navigate("log") { launchSingleTop = true }
                    },
                    onNavigateToConnections = {
                        navController.navigate("connections") { launchSingleTop = true }
                    },
                    onNavigateToBackup = {
                        navController.navigate("backup") { launchSingleTop = true }
                    },
                    onNavigateToLicense = {
                        navController.navigate("license") { launchSingleTop = true }
                    }
                )
            }
            composable("subscriptions") {
                SubscriptionScreen(
                    onNavigateBack = { navController.popBackStack() },
                    onNavigateToGroupNodes = { groupId ->
                        navController.navigate("group_nodes/$groupId") {
                            launchSingleTop = true
                        }
                    },
                    pendingExternalImport = pendingExternalImport,
                    onExternalImportHandled = onExternalImportHandled
                )
            }
            composable(
                route = "group_nodes/{groupId}",
                arguments = listOf(navArgument("groupId") { type = NavType.LongType })
            ) { backStackEntry ->
                val groupId = backStackEntry.arguments?.getLong("groupId") ?: 0L
                GroupNodesScreen(
                    subscriptionId = groupId,
                    onEditNode = { nodeId ->
                        navController.navigate("node_edit/$nodeId")
                    },
                    onNavigateBack = { navController.popBackStack() }
                )
            }
            composable(
                route = "node_edit/{nodeId}",
                arguments = listOf(navArgument("nodeId") { type = NavType.LongType })
            ) { backStackEntry ->
                val nodeId = backStackEntry.arguments?.getLong("nodeId") ?: 0L
                NodeEditScreen(
                    nodeId = nodeId,
                    onNavigateBack = { navController.popBackStack() }
                )
            }
            composable("per_app_proxy") {
                PerAppProxyScreen(
                    onNavigateBack = { navController.popBackStack() }
                )
            }
            composable("log") {
                LogScreen(onNavigateBack = { navController.popBackStack() })
            }
            composable("connections") {
                ConnectionsScreen(onNavigateBack = { navController.popBackStack() })
            }
            composable("backup") {
                BackupScreen(onNavigateBack = { navController.popBackStack() })
            }
            composable("routing") {
                RoutingSettingsScreen(
                    onNavigateBack = { navController.popBackStack() }
                )
            }
            composable("license") {
                LicenseScreen(
                    onNavigateBack = { navController.popBackStack() }
                )
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun MainScreen(
    onNavigateToSubscriptions: () -> Unit,
    onNavigateToPerAppProxy: () -> Unit,
    onNavigateToRouting: () -> Unit,
    onNavigateToLog: () -> Unit,
    onNavigateToConnections: () -> Unit,
    onNavigateToBackup: () -> Unit,
    onNavigateToLicense: () -> Unit
) {
    val pagerState = rememberPagerState(pageCount = { bottomNavItems.size })
    val coroutineScope = rememberCoroutineScope()
    val haptic = LocalHapticFeedback.current
    val density = LocalDensity.current
    val navBarBottom = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    val dockBottomPadding = navBarBottom + 14.dp
    val dockBottomPaddingPx = with(density) { dockBottomPadding.toPx().roundToInt() }
    val scrollThresholdPx = with(density) { 12.dp.toPx() }
    var measuredDockHeightPx by remember { mutableIntStateOf(0) }
    var dockVisible by remember { mutableStateOf(true) }
    val dockHeight = if (measuredDockHeightPx > 0) {
        with(density) { measuredDockHeightPx.toDp() }
    } else {
        60.dp
    }
    val bottomBarClearance = dockBottomPadding + dockHeight + 16.dp

    LaunchedEffect(pagerState.currentPage) {
        dockVisible = true
    }

    val dockScrollConnection = remember(scrollThresholdPx) {
        object : NestedScrollConnection {
            private var accumulatedDy = 0f

            override fun onPostScroll(
                consumed: Offset,
                available: Offset,
                source: NestedScrollSource
            ): Offset {
                val dy = consumed.y
                if (dy == 0f) return Offset.Zero
                if ((dy > 0f && accumulatedDy < 0f) || (dy < 0f && accumulatedDy > 0f)) {
                    accumulatedDy = 0f
                }
                accumulatedDy += dy
                if (accumulatedDy <= -scrollThresholdPx) {
                    dockVisible = false
                    accumulatedDy = 0f
                } else if (accumulatedDy >= scrollThresholdPx) {
                    dockVisible = true
                    accumulatedDy = 0f
                }
                return Offset.Zero
            }
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.surface)
    ) {
        HorizontalPager(
            state = pagerState,
            modifier = Modifier
                .fillMaxSize()
                .nestedScroll(dockScrollConnection),
            userScrollEnabled = true
        ) { page ->
            when (page) {
                0 -> HomeScreen(bottomBarPadding = bottomBarClearance)
                1 -> SettingsScreen(
                    bottomBarPadding = bottomBarClearance,
                    onNavigateToSubscriptions = onNavigateToSubscriptions,
                    onNavigateToPerAppProxy = onNavigateToPerAppProxy,
                    onNavigateToRouting = onNavigateToRouting,
                    onNavigateToLog = onNavigateToLog,
                    onNavigateToConnections = onNavigateToConnections,
                    onNavigateToBackup = onNavigateToBackup,
                    onNavigateToLicense = onNavigateToLicense
                )
            }
        }

        AnimatedVisibility(
            visible = dockVisible,
            enter = slideInVertically(
                animationSpec = tween(durationMillis = 220, easing = FastOutSlowInEasing),
                initialOffsetY = { fullHeight -> fullHeight + dockBottomPaddingPx }
            ) + fadeIn(animationSpec = tween(durationMillis = 180)),
            exit = slideOutVertically(
                animationSpec = tween(durationMillis = 200, easing = FastOutSlowInEasing),
                targetOffsetY = { fullHeight -> fullHeight + dockBottomPaddingPx }
            ) + fadeOut(animationSpec = tween(durationMillis = 150)),
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(horizontal = 24.dp)
                .padding(bottom = dockBottomPadding)
        ) {
            FloatingBottomDock(
                selectedIndex = pagerState.targetPage,
                onSelect = { index ->
                    if (pagerState.targetPage != index) {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    }
                    coroutineScope.launch {
                        pagerState.animateScrollToPage(index)
                    }
                },
                modifier = Modifier.onSizeChanged {
                    if (it.height > 0) measuredDockHeightPx = it.height
                }
            )
        }
    }
}

@Composable
private fun FloatingBottomDock(
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        modifier = modifier,
        shape = CircleShape,
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        tonalElevation = 4.dp,
        shadowElevation = 10.dp,
        border = BorderStroke(
            width = 1.dp,
            color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.4f)
        )
    ) {
        Row(
            modifier = Modifier
                .padding(6.dp)
                .selectableGroup(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            bottomNavItems.forEachIndexed { index, item ->
                val selected = selectedIndex == index
                val pillColor by animateColorAsState(
                    targetValue = if (selected) {
                        MaterialTheme.colorScheme.secondaryContainer
                    } else {
                        Color.Transparent
                    },
                    animationSpec = tween(durationMillis = 220),
                    label = "dockPillColor"
                )
                val contentColor by animateColorAsState(
                    targetValue = if (selected) {
                        MaterialTheme.colorScheme.onSecondaryContainer
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    animationSpec = tween(durationMillis = 220),
                    label = "dockContentColor"
                )
                Row(
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(pillColor)
                        .selectable(
                            selected = selected,
                            role = Role.Tab,
                            onClick = { onSelect(index) }
                        )
                        .widthIn(min = 104.dp)
                        .heightIn(min = 48.dp)
                        .padding(horizontal = 22.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = if (selected) item.selectedIcon else item.unselectedIcon,
                        contentDescription = null,
                        tint = contentColor,
                        modifier = Modifier.size(22.dp)
                    )
                    Text(
                        text = stringResource(item.label),
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                        color = contentColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}
