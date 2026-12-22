package se.guardian.pixel.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable

private val GuardianDarkScheme = darkColorScheme(
    primary = GuardianPrimary,
    onPrimary = GuardianOnPrimary,
    primaryContainer = GuardianPrimaryContainer,
    onPrimaryContainer = GuardianOnPrimaryContainer,
    secondary = GuardianSecondary,
    onSecondary = GuardianOnPrimary,
    background = GuardianBg,
    onBackground = GuardianForeground,
    surface = GuardianSurface,
    onSurface = GuardianForeground,
    surfaceVariant = GuardianCard,
    onSurfaceVariant = GuardianMuted,
    outline = GuardianBorder,
    error = GuardianError,
    onError = GuardianOnPrimary,
)

@Composable
fun PixelGuardianTheme(
    darkTheme: Boolean = true,
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = GuardianDarkScheme,
        typography = Typography,
        content = content,
    )
}
