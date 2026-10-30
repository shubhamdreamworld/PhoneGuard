package com.biofield.securitymanager

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.biofield.securitymanager.data.prefs.SettingsRepository
import com.biofield.securitymanager.data.prefs.ThemeMode
import com.biofield.securitymanager.ui.navigation.PhoneGuardApp
import com.biofield.securitymanager.ui.theme.PhoneGuardTheme
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

@AndroidEntryPoint
class MainActivity : AppCompatActivity() {

    @Inject lateinit var settingsRepository: SettingsRepository

    private var pendingDestination by mutableStateOf<String?>(null)
    private var pendingText by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        pendingDestination = intent?.getStringExtra(EXTRA_DESTINATION)
        pendingText = intent?.getStringExtra(EXTRA_TEXT)
        setContent {
            val settings by settingsRepository.settings.collectAsStateWithLifecycle(initialValue = null)
            val s = settings
            val dark = when (s?.themeMode) {
                ThemeMode.LIGHT -> false
                ThemeMode.DARK -> true
                else -> isSystemInDarkTheme()
            }
            PhoneGuardTheme(darkTheme = dark, dynamicColor = s?.dynamicColor ?: true) {
                if (s != null) {
                    PhoneGuardApp(
                        onboardingDone = s.onboardingDone,
                        startDestination = pendingDestination,
                        sharedText = pendingText,
                        consumeStartDestination = { pendingDestination = null; pendingText = null },
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        pendingDestination = intent.getStringExtra(EXTRA_DESTINATION)
        pendingText = intent.getStringExtra(EXTRA_TEXT)
    }

    companion object {
        const val EXTRA_DESTINATION = "destination"
        const val EXTRA_TEXT = "shared_text"
    }
}
