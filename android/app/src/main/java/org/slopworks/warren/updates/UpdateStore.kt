package org.slopworks.warren.updates

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit

private const val KEY_AUTOMATIC = "automatic"
private const val KEY_CHANNEL = "channel"
private const val KEY_SKIPPED = "skipped"
private const val KEY_PERMISSION_ASKED = "permission_asked"

internal fun Context.updatePreferences(): SharedPreferences = getSharedPreferences("updates", Context.MODE_PRIVATE)
internal fun automaticChecks(context: Context): Boolean? =
    context.updatePreferences().let { if (it.contains(KEY_AUTOMATIC)) it.getBoolean(KEY_AUTOMATIC, false) else null }
internal fun setAutomaticChecks(context: Context, enabled: Boolean) = context.updatePreferences().edit { putBoolean(KEY_AUTOMATIC, enabled) }
internal fun updateChannel(context: Context, installed: String): UpdateChannel =
    UpdateChannel.parse(context.updatePreferences().getString(KEY_CHANNEL, null)) ?: defaultChannelFor(installed)
internal fun setUpdateChannel(context: Context, channel: UpdateChannel) = context.updatePreferences().edit { putString(KEY_CHANNEL, channel.wireName) }
internal fun skippedVersion(context: Context): String? = context.updatePreferences().getString(KEY_SKIPPED, null)
internal fun setSkippedVersion(context: Context, version: String) = context.updatePreferences().edit { putString(KEY_SKIPPED, version) }
internal fun clearSkippedVersion(context: Context) = context.updatePreferences().edit { remove(KEY_SKIPPED) }
internal fun permissionAsked(context: Context): Boolean = context.updatePreferences().getBoolean(KEY_PERMISSION_ASKED, false)
internal fun markPermissionAsked(context: Context) = context.updatePreferences().edit { putBoolean(KEY_PERMISSION_ASKED, true) }
