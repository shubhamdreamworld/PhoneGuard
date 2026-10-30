package com.biofield.securitymanager.ui.smishing

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import com.biofield.securitymanager.MainActivity

/** ACTION_SEND (text/plain) share target. Forwards the text to MainActivity's smishing screen and finishes. */
class SmishingShareActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val text = intent?.getStringExtra(Intent.EXTRA_TEXT)?.take(MAX_CHARS)
            ?: intent?.getStringExtra(Intent.EXTRA_SUBJECT)?.take(MAX_CHARS)
        startActivity(
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                .putExtra(MainActivity.EXTRA_DESTINATION, "smishing")
                .putExtra(MainActivity.EXTRA_TEXT, text),
        )
        finish()
    }

    private companion object { const val MAX_CHARS = 4000 }
}
