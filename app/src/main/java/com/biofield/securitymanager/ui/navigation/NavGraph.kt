package com.biofield.securitymanager.ui.navigation

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.toRoute
import com.biofield.securitymanager.R
import com.biofield.securitymanager.ui.apps.AppDetailScreen
import com.biofield.securitymanager.ui.apps.AppsScreen
import com.biofield.securitymanager.ui.finding.FindingDetailScreen
import com.biofield.securitymanager.ui.history.HistoryScreen
import com.biofield.securitymanager.ui.home.HomeScreen
import com.biofield.securitymanager.ui.onboarding.OnboardingScreen
import com.biofield.securitymanager.ui.permissions.PermissionGroupScreen
import com.biofield.securitymanager.ui.scan.ScanResultsScreen
import com.biofield.securitymanager.ui.settings.DatabaseInfoScreen
import com.biofield.securitymanager.ui.settings.LicencesScreen
import com.biofield.securitymanager.ui.settings.ListenerDisclosureScreen
import com.biofield.securitymanager.ui.settings.PrivacyScreen
import com.biofield.securitymanager.ui.settings.SettingsScreen
import com.biofield.securitymanager.ui.smishing.SmishingScreen
import kotlinx.serialization.Serializable

// Type-safe routes
@Serializable object OnboardingRoute
@Serializable object HomeRoute
@Serializable object AppsRoute
@Serializable object HistoryRoute
@Serializable object SettingsRoute
@Serializable data class FindingRoute(val id: Long)
@Serializable data class AppDetailRoute(val packageName: String)
@Serializable data class PermissionGroupRoute(val groupId: String)
@Serializable object ScanResultsRoute
@Serializable data class SmishingRoute(val sharedText: String? = null)
@Serializable object PrivacyRoute
@Serializable object DatabaseInfoRoute
@Serializable object LicencesRoute
@Serializable object ListenerDisclosureRoute

private data class TopLevel(val route: Any, val label: Int, val selected: androidx.compose.ui.graphics.vector.ImageVector, val unselected: androidx.compose.ui.graphics.vector.ImageVector)

private val topLevel = listOf(
    TopLevel(HomeRoute, R.string.nav_home, Icons.Filled.Home, Icons.Outlined.Home),
    TopLevel(AppsRoute, R.string.nav_apps, Icons.Filled.Apps, Icons.Outlined.Apps),
    TopLevel(HistoryRoute, R.string.nav_history, Icons.Filled.History, Icons.Outlined.History),
    TopLevel(SettingsRoute, R.string.nav_settings, Icons.Filled.Settings, Icons.Outlined.Settings),
)

@Composable
fun PhoneGuardApp(onboardingDone: Boolean, startDestination: String?, sharedText: String?, consumeStartDestination: () -> Unit) {
    val navController = rememberNavController()
    val backStack by navController.currentBackStackEntryAsState()
    val dest = backStack?.destination
    val showBar = topLevel.any { t -> dest?.hasRoute(t.route::class) == true }

    LaunchedEffect(startDestination, onboardingDone) {
        if (startDestination != null && onboardingDone) {
            when (startDestination) {
                "smishing" -> navController.navigate(SmishingRoute(sharedText))
                "scan" -> navController.navigate(ScanResultsRoute)
                "history" -> navController.navigate(HistoryRoute) { launchSingleTop = true; popUpTo(HomeRoute) { saveState = true }; restoreState = true }
                else -> {}
            }
            consumeStartDestination()
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        bottomBar = {
            if (showBar) NavigationBar {
                topLevel.forEach { t ->
                    val selected = dest?.hasRoute(t.route::class) == true
                    NavigationBarItem(
                        selected = selected,
                        onClick = {
                            navController.navigate(t.route) {
                                popUpTo(navController.graph.findStartDestination().id) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = { Icon(if (selected) t.selected else t.unselected, contentDescription = null) },
                        label = { Text(stringResource(t.label)) },
                    )
                }
            }
        },
    ) { padding ->
        NavHost(
            navController = navController,
            startDestination = if (onboardingDone) HomeRoute else OnboardingRoute,
            modifier = Modifier.padding(bottom = if (showBar) padding.calculateBottomPadding() else 0.dp),
        ) {
            composable<OnboardingRoute> {
                OnboardingScreen(onDone = { navController.navigate(HomeRoute) { popUpTo(OnboardingRoute) { inclusive = true } } })
            }
            composable<HomeRoute> {
                HomeScreen(
                    onFinding = { navController.navigate(FindingRoute(it)) },
                    onAllFindings = { navController.navigate(ScanResultsRoute) },
                    onSmishing = { navController.navigate(SmishingRoute()) },
                )
            }
            composable<AppsRoute> {
                AppsScreen(onApp = { navController.navigate(AppDetailRoute(it)) }, onPermissionGroup = { navController.navigate(PermissionGroupRoute(it)) })
            }
            composable<HistoryRoute> { HistoryScreen(onApp = { navController.navigate(AppDetailRoute(it)) }) }
            composable<SettingsRoute> {
                SettingsScreen(
                    onPrivacy = { navController.navigate(PrivacyRoute) },
                    onDatabase = { navController.navigate(DatabaseInfoRoute) },
                    onLicences = { navController.navigate(LicencesRoute) },
                    onListenerDisclosure = { navController.navigate(ListenerDisclosureRoute) },
                )
            }
            composable<FindingRoute> {
                FindingDetailScreen(onBack = { navController.popBackStack() }, onApp = { navController.navigate(AppDetailRoute(it)) })
            }
            composable<AppDetailRoute> { entry ->
                val route = entry.toRoute<AppDetailRoute>()
                AppDetailScreen(packageName = route.packageName, onBack = { navController.popBackStack() }, onFinding = { navController.navigate(FindingRoute(it)) })
            }
            composable<PermissionGroupRoute> { entry ->
                val route = entry.toRoute<PermissionGroupRoute>()
                PermissionGroupScreen(groupId = route.groupId, onBack = { navController.popBackStack() }, onApp = { navController.navigate(AppDetailRoute(it)) })
            }
            composable<ScanResultsRoute> { ScanResultsScreen(onBack = { navController.popBackStack() }, onFinding = { navController.navigate(FindingRoute(it)) }) }
            composable<SmishingRoute> { entry ->
                val route = entry.toRoute<SmishingRoute>()
                SmishingScreen(initialText = route.sharedText, onBack = { navController.popBackStack() })
            }
            composable<PrivacyRoute> { PrivacyScreen(onBack = { navController.popBackStack() }) }
            composable<DatabaseInfoRoute> { DatabaseInfoScreen(onBack = { navController.popBackStack() }) }
            composable<LicencesRoute> { LicencesScreen(onBack = { navController.popBackStack() }) }
            composable<ListenerDisclosureRoute> { ListenerDisclosureScreen(onBack = { navController.popBackStack() }) }
        }
    }
}

