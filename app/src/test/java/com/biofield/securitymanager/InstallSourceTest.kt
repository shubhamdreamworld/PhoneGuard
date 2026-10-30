package com.biofield.securitymanager

import com.biofield.securitymanager.engine.inventory.InstallSourceResolver
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Install-source classification decides `sideloaded`, which most CRITICAL rules
 * depend on. Getting it wrong turns an ordinary app into a severe finding.
 *
 * The case that motivated these tests: WhatsApp, installed from Indus Appstore
 * on the test handset, was classed as sideloaded. Combined with the SMS
 * permission it uses for OTP autofill, that produced a CRITICAL
 * `sideload_sms` finding against the most widely used app in the country.
 */
class InstallSourceTest {

    @Test fun `play store is recognised`() {
        assertEquals(InstallSourceResolver.PLAY, InstallSourceResolver.categoryOf("com.android.vending", false))
        assertTrue(InstallSourceResolver.isStore(InstallSourceResolver.PLAY))
    }

    @Test fun `indus appstore is a store, not a sideload`() {
        val c = InstallSourceResolver.categoryOf("com.indus.appstore", false)
        assertEquals(InstallSourceResolver.OEM_STORE, c)
        assertTrue(InstallSourceResolver.isStore(c))
    }

    /**
     * The generic rule: any preinstalled installer is a vendor channel. This is
     * what keeps the classification correct on devices whose store is not in
     * the hardcoded list.
     */
    @Test fun `an unknown but preinstalled installer counts as a vendor store`() {
        val c = InstallSourceResolver.categoryOf("com.someoem.appstore", isSystem = false, installerIsSystemApp = true)
        assertEquals(InstallSourceResolver.OEM_STORE, c)
        assertTrue(InstallSourceResolver.isStore(c))
    }

    @Test fun `an unknown non-system installer is still untrusted`() {
        val c = InstallSourceResolver.categoryOf("com.random.dropper", isSystem = false, installerIsSystemApp = false)
        assertEquals(InstallSourceResolver.UNKNOWN, c)
        assertFalse(InstallSourceResolver.isStore(c))
    }

    /**
     * Being a system app must not launder a browser or messenger into a store.
     * Chrome and WhatsApp are preinstalled on many devices, and an APK arriving
     * through them is exactly the sideload path that matters.
     */
    @Test fun `preinstalled browsers and messengers are not treated as stores`() {
        val chrome = InstallSourceResolver.categoryOf("com.android.chrome", isSystem = false, installerIsSystemApp = true)
        assertEquals(InstallSourceResolver.BROWSER, chrome)
        assertFalse(InstallSourceResolver.isStore(chrome))

        val wa = InstallSourceResolver.categoryOf("com.whatsapp", isSystem = false, installerIsSystemApp = true)
        assertEquals(InstallSourceResolver.MESSAGING, wa)
        assertFalse(InstallSourceResolver.isStore(wa))

        val installer = InstallSourceResolver.categoryOf("com.google.android.packageinstaller", isSystem = false, installerIsSystemApp = true)
        assertEquals(InstallSourceResolver.PACKAGE_INSTALLER, installer)
        assertFalse(InstallSourceResolver.isStore(installer))
    }

    @Test fun `adb install is not a store`() {
        val c = InstallSourceResolver.categoryOf(null, isSystem = false)
        assertEquals(InstallSourceResolver.ADB, c)
        assertFalse(InstallSourceResolver.isStore(c))
    }

    @Test fun `system app with no installer is system`() {
        assertEquals(InstallSourceResolver.SYSTEM, InstallSourceResolver.categoryOf(null, isSystem = true))
    }
}
