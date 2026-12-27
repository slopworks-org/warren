package org.slopworks.warren.vpn

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

internal class BooleanPrefFlow(private val key: String, private val default: Boolean = true) {
    private val lock = Any()
    @Volatile private var initialized = false
    private val state = MutableStateFlow(default)

    fun flow(context: Context): StateFlow<Boolean> {
        if (!initialized) synchronized(lock) {
            if (!initialized) {
                state.value = prefs(context).getBoolean(key, default)
                initialized = true
            }
        }
        return state.asStateFlow()
    }

    fun set(context: Context, enabled: Boolean) = synchronized(lock) {
        initialized = true
        prefs(context).edit { putBoolean(key, enabled) }
        state.value = enabled
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences("connection", Context.MODE_PRIVATE)
}

internal object ConnectionPrefs {
    val acceptExternalRoutes = BooleanPrefFlow("accept_external_routes")
    val acceptDns = BooleanPrefFlow("accept_dns")
}
