package org.fossaccountability.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val SlateBg = Color(0xFF0F172A)
val SlateCard = Color(0xFF1E293B)
val SlateOutline = Color(0xFF334155)
val AccentBlue = Color(0xFF3B82F6)
val EmeraldOk = Color(0xFF10B981)
val AmberWarn = Color(0xFFF59E0B)
val RoseAlert = Color(0xFFEF4444)

private val DarkPalette = darkColorScheme(
    primary = AccentBlue,
    onPrimary = Color.White,
    background = SlateBg,
    onBackground = Color(0xFFF8FAFC),
    surface = SlateCard,
    onSurface = Color(0xFFF8FAFC),
    surfaceVariant = Color(0xFF162033),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = SlateOutline,
    error = RoseAlert,
)

@Composable
fun FossAccountabilityTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = DarkPalette,
        content = content,
    )
}
