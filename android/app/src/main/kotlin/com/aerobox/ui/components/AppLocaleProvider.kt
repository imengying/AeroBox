package com.aerobox.ui.components

import android.content.res.Configuration
import androidx.activity.compose.LocalActivityResultRegistryOwner
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import com.aerobox.utils.AppLocaleManager
import com.aerobox.utils.findComponentActivity

@Composable
fun ProvideAppLocale(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val configuration = LocalConfiguration.current
    val activityResultRegistryOwner =
        LocalActivityResultRegistryOwner.current ?: context.findComponentActivity()
    val localizedContext = remember(context, configuration) {
        AppLocaleManager.localizedContext(context)
    }
    val localizedConfiguration = remember(localizedContext, configuration) {
        Configuration(localizedContext.resources.configuration)
    }
    CompositionLocalProvider(
        LocalContext provides localizedContext,
        LocalConfiguration provides localizedConfiguration,
        LocalLayoutDirection provides LayoutDirection.Ltr
    ) {
        if (activityResultRegistryOwner != null) {
            CompositionLocalProvider(
                LocalActivityResultRegistryOwner provides activityResultRegistryOwner,
                content = content
            )
        } else {
            content()
        }
    }
}
