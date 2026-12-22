package se.guardian.pixel

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
import se.guardian.pixel.ui.GuardianAppScreen
import se.guardian.pixel.ui.GuardianViewModel
import se.guardian.pixel.ui.theme.PixelGuardianTheme

class MainActivity : ComponentActivity() {

    private val guardianViewModel: GuardianViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT),
        )
        handleIncomingShareIntent(intent)
        setContent {
            PixelGuardianTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    GuardianAppScreen(viewModel = guardianViewModel)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingShareIntent(intent)
    }

    private fun handleIncomingShareIntent(intent: Intent?) {
        if (intent?.getBooleanExtra("auto_import_usb_pairing", false) == true) {
            guardianViewModel.importUsbPairingIfPresent(openRemoteOnImport = true)
        }
        if (intent?.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            val shared = intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty().trim()
            if (shared.isNotEmpty()) {
                guardianViewModel.inspectSharedText(shared)
            }
        }
    }
}
