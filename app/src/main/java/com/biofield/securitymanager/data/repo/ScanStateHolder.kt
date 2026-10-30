package com.biofield.securitymanager.data.repo

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject
import javax.inject.Singleton

enum class ScanStep { DEVICE_CHECKS, INVENTORY, APP_ANALYSIS, TRACKERS, SAVING }

sealed interface ScanState {
    data object Idle : ScanState
    data class Running(val step: ScanStep, val done: Int, val total: Int, val currentLabel: String) : ScanState {
        val fraction: Float? get() = if (total > 0) done.toFloat() / total else null
    }
    data class Finished(val runId: Long, val newFindings: Int, val cancelled: Boolean) : ScanState
    data class Failed(val message: String) : ScanState
}

/** Process-wide scan progress shared by the foreground service, the worker and the UI. Real progress only. */
@Singleton
class ScanStateHolder @Inject constructor() {
    private val _state = MutableStateFlow<ScanState>(ScanState.Idle)
    val state: StateFlow<ScanState> = _state.asStateFlow()

    val isRunning: Boolean get() = _state.value is ScanState.Running

    fun update(s: ScanState) { _state.value = s }
    fun reset() { _state.value = ScanState.Idle }
}
