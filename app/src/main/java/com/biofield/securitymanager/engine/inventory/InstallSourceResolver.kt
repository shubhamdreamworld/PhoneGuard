package com.biofield.securitymanager.engine.inventory

import android.content.pm.PackageManager
import android.os.Build

/** Maps an installer package to a coarse category. Pure mapping plus one PackageManager call. */
object InstallSourceResolver {
    const val PLAY = "PLAY"
    const val OEM_STORE = "OEM_STORE"
    const val BROWSER = "BROWSER"
    const val MESSAGING = "MESSAGING"
    const val FILE_MANAGER = "FILE_MANAGER"
    const val PACKAGE_INSTALLER = "PACKAGE_INSTALLER"
    const val ADB = "ADB"
    const val SYSTEM = "SYSTEM"
    const val UNKNOWN = "UNKNOWN"

    private val stores = setOf(
        "com.sec.android.app.samsungapps", "com.xiaomi.mipicks", "com.xiaomi.market", "com.huawei.appmarket",
        "com.oppo.market", "com.heytap.market", "com.vivo.appstore", "com.bbk.appstore", "com.amazon.venezia",
        "org.fdroid.fdroid", "com.aurora.store", "com.oneplus.backuprestore", "com.realme.appmarket",
        "com.google.android.feedback", "com.android.vending.updater", "com.nothing.appstore",
        // Indus Appstore (PhonePe) ships preinstalled on many Indian devices and
        // was installing 5 apps on the test handset, including WhatsApp. Without
        // it, every app from this store counted as sideloaded, and WhatsApp's
        // OTP-autofill SMS permission then fired `sideload_sms` as CRITICAL.
        "com.indus.appstore",
        // Motorola's preload/update channel, seen as a system app on Edge 70 Pro.
        "com.dti.motorola",
    )
    private val browsers = setOf(
        "com.android.chrome", "org.mozilla.firefox", "com.brave.browser", "com.opera.browser", "com.opera.mini.native",
        "com.microsoft.emmx", "com.UCMobile.intl", "com.sec.android.app.sbrowser", "com.mi.globalbrowser",
        "com.duckduckgo.mobile.android", "com.kiwibrowser.browser", "com.vivaldi.browser", "com.heytap.browser",
    )
    private val messengers = setOf(
        "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "org.telegram.messenger.web", "com.facebook.orca",
        "com.google.android.apps.messaging", "com.instagram.android", "com.facebook.katana", "com.snapchat.android",
        "com.imo.android.imoim", "com.viber.voip", "org.thoughtcrime.securesms", "com.discord",
    )
    private val fileManagers = setOf(
        "com.google.android.apps.nbu.files", "com.mi.android.globalFileexplorer", "com.sec.android.app.myfiles",
        "com.android.documentsui", "com.google.android.documentsui", "com.coloros.filemanager", "com.oneplus.filemanager",
        "com.estrongs.android.pop", "com.alphainventor.filemanager", "com.lonelycatgames.Xplore", "com.android.fileexplorer",
        "com.vivo.filemanager", "com.google.android.apps.docs", "com.android.providers.downloads.ui",
    )
    private val packageInstallers = setOf(
        "com.google.android.packageinstaller", "com.android.packageinstaller", "com.samsung.android.packageinstaller",
        "com.miui.packageinstaller", "com.oplus.packageinstaller",
    )

    /**
     * Maps an installer to a category.
     *
     * `installerIsSystemApp` matters more than the hardcoded list below. Every
     * Android OEM ships its own store, and new ones appear — a fixed list is
     * always out of date somewhere, and each omission turns an ordinary app
     * into a "sideloaded" one. On the test device that misread WhatsApp,
     * installed from Indus Appstore, as sideloaded, which combined with its
     * OTP-reading SMS permission to produce a CRITICAL finding about the most
     * widely used app in the country.
     *
     * An installer that is itself a preinstalled system package is a vendor
     * channel by definition, and cannot be impersonated: a malicious app
     * cannot take an existing package name, and a non-system app carrying one
     * will not satisfy this test.
     */
    fun categoryOf(installer: String?, isSystem: Boolean, installerIsSystemApp: Boolean = false): String = when {
        installer == "com.android.vending" -> PLAY
        installer != null && installerIsSystemApp && installer !in browsers &&
            installer !in messengers && installer !in fileManagers &&
            installer !in packageInstallers -> OEM_STORE
        installer != null && installer in stores -> OEM_STORE
        installer != null && installer in browsers -> BROWSER
        installer != null && installer in messengers -> MESSAGING
        installer != null && installer in fileManagers -> FILE_MANAGER
        installer != null && installer in packageInstallers -> PACKAGE_INSTALLER
        installer == null && isSystem -> SYSTEM
        installer == null -> ADB
        else -> UNKNOWN
    }

    fun isStore(category: String) = category == PLAY || category == OEM_STORE || category == SYSTEM

    /** True when the installing package is itself preinstalled, i.e. a vendor channel. */
    fun isSystemInstaller(pm: PackageManager, installer: String?): Boolean {
        if (installer.isNullOrBlank()) return false
        return try {
            val ai = pm.getApplicationInfo(installer, 0)
            (ai.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (ai.flags and android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        } catch (_: Exception) {
            false
        }
    }

    /** Returns the installing package (API 30+: InstallSourceInfo) or null when unknown / adb / system. */
    fun installerOf(pm: PackageManager, packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val info = pm.getInstallSourceInfo(packageName)
            info.installingPackageName ?: info.initiatingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(packageName)
        }
    } catch (_: Exception) {
        null
    }
}
