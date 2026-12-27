package org.slopworks.warren.updates

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.slopworks.warren.ui.WarrenUpdateError
import org.slopworks.warren.ui.WarrenUpdates

internal class UpdateController(
    private val scope: CoroutineScope,
    private val installedVersion: String,
    private val installedVersionCode: Long,
    initialChannel: UpdateChannel,
    initialAutomatic: Boolean?,
    initialNotificationsEnabled: Boolean,
    private val loadRelease: suspend (UpdateChannel, String, Long) -> Release? = ::latestRelease,
    private val onPersistAutomatic: (Boolean) -> Unit = {},
    private val onPersistChannel: (UpdateChannel) -> Unit = {},
) {
    private var channel: UpdateChannel = initialChannel
    private var availableRelease: Release? = null
    private var checkJob: Job? = null
    private var checkGeneration = 0L

    private val _state = MutableStateFlow(
        WarrenUpdates(installedVersion, initialChannel, initialAutomatic, initialNotificationsEnabled),
    )
    val state: StateFlow<WarrenUpdates> = _state.asStateFlow()

    fun availableDownloadUrl(): String? = availableRelease?.downloadUrl

    fun setAutomatic(enabled: Boolean) {
        onPersistAutomatic(enabled)
        _state.value = _state.value.copy(automatic = enabled)
    }

    fun setNotificationsEnabled(enabled: Boolean) {
        _state.value = _state.value.copy(notificationsEnabled = enabled)
    }

    fun setError(error: WarrenUpdateError?) {
        _state.value = _state.value.copy(error = error)
    }

    fun clearErrorIf(error: WarrenUpdateError) {
        if (_state.value.error == error) setError(null)
    }

    fun selectChannel(next: UpdateChannel) {
        if (channel == next) return
        channel = next
        onPersistChannel(next)
        checkGeneration++
        checkJob?.cancel()
        checkJob = null
        availableRelease = null
        _state.value = _state.value.copy(channel = next, busy = false, availableVersion = null, upToDate = false, error = null)
        checkForUpdates()
    }

    fun checkForUpdates() {
        if (_state.value.busy) return
        val targetChannel = channel
        val generation = ++checkGeneration
        _state.value = _state.value.copy(busy = true, upToDate = false, error = null)
        checkJob = scope.launch {
            try {
                val release = loadRelease(targetChannel, installedVersion, installedVersionCode)
                if (generation != checkGeneration || channel != targetChannel) return@launch
                availableRelease = release
                _state.value = _state.value.copy(busy = false, availableVersion = release?.version, upToDate = release == null, error = null)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                if (generation != checkGeneration || channel != targetChannel) return@launch
                _state.value = _state.value.copy(busy = false, upToDate = false, error = WarrenUpdateError.CHECK_FAILED)
            }
        }
    }
}
