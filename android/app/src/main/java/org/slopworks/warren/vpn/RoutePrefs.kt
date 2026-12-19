package org.slopworks.warren.vpn

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

internal object RoutePrefs {
    private const val PREFS = "connection"
    private const val KEY_ACCEPT_EXTERNAL_ROUTES = "accept_external_routes"

    private val lock = Any()
    @Volatile private var initialized = false
    private val mutableAcceptExternalRoutes = MutableStateFlow(true)

    fun acceptExternalRoutes(context: Context): StateFlow<Boolean> {
        ensureLoaded(context)
        return mutableAcceptExternalRoutes.asStateFlow()
    }

    fun isAcceptExternalRoutes(context: Context): Boolean {
        ensureLoaded(context)
        return mutableAcceptExternalRoutes.value
    }

    fun setAcceptExternalRoutes(context: Context, enabled: Boolean) {
        synchronized(lock) {
            initialized = true
            context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(KEY_ACCEPT_EXTERNAL_ROUTES, enabled)
                .apply()
            mutableAcceptExternalRoutes.value = enabled
        }
    }

    private fun ensureLoaded(context: Context) {
        if (initialized) return
        synchronized(lock) {
            if (initialized) return
            val stored = context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getBoolean(KEY_ACCEPT_EXTERNAL_ROUTES, true)
            mutableAcceptExternalRoutes.value = stored
            initialized = true
        }
    }
}
