package org.fossaccountability.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import org.fossaccountability.app.ui.ControlPlaneApp
import org.fossaccountability.app.ui.theme.FossAccountabilityTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val initialPairingUri = intent?.dataString
        setContent {
            FossAccountabilityTheme {
                ControlPlaneApp(initialPairingUri = initialPairingUri)
            }
        }
    }
}
