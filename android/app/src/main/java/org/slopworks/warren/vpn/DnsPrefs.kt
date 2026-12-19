package org.slopworks.warren.vpn

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

internal object DnsPrefs {
    private const val PREFS = "connection"
    private const val KEY_ACCEPT_DNS = "accept_dns"

    private val lock = Any()
    @Volatile private var initialized = false
    private val mutableAcceptDns = MutableStateFlow(true)

    fun acceptDns(context: Context): StateFlow<Boolean> {
        ensureLoaded(context)
        return mutableAcceptDns.asStateFlow()
    }

    fun isAcceptDns(context: Context): Boolean {
        ensureLoaded(context)
        return mutableAcceptDns.value
    }

    fun setAcceptDns(context: Context, enabled: Boolean) {
        synchronized(lock) {
            initialized = true
            context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit { putBoolean(KEY_ACCEPT_DNS, enabled) }
            mutableAcceptDns.value = enabled
        }
    }

    private fun ensureLoaded(context: Context) {
        if (initialized) return
        synchronized(lock) {
            if (initialized) return
            val stored = context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getBoolean(KEY_ACCEPT_DNS, true)
            mutableAcceptDns.value = stored
            initialized = true
        }
    }
}
