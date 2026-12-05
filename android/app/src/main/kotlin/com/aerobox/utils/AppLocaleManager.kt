package com.aerobox.utils

import android.content.Context
import android.content.res.Configuration
import android.os.LocaleList
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import java.util.Locale

/** The Android app always uses Simplified Chinese, independently of the system locale. */
object AppLocaleManager {
    fun localizedContext(base: Context): Context {
        val configuration = base.resources.configuration
        if (configuration.locales.size() == 1 && configuration.locales[0] == Locale.SIMPLIFIED_CHINESE) {
            return base
        }
        return base.createConfigurationContext(Configuration(configuration).apply {
            setLocales(LocaleList(Locale.SIMPLIFIED_CHINESE))
        })
    }

    fun string(base: Context, @StringRes resId: Int, vararg formatArgs: Any): String {
        val context = localizedContext(base)
        return if (formatArgs.isEmpty()) context.getString(resId) else context.getString(resId, *formatArgs)
    }

    fun countString(
        base: Context,
        @PluralsRes resId: Int,
        quantity: Int,
        vararg formatArgs: Any
    ): String = localizedContext(base).resources.getQuantityString(resId, quantity, quantity, *formatArgs)
}
