package se.guardian.pixel.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import se.guardian.pixel.ui.theme.GuardianBorder
import se.guardian.pixel.ui.theme.GuardianCard
import se.guardian.pixel.ui.theme.GuardianForeground
import se.guardian.pixel.ui.theme.GuardianMuted
import se.guardian.pixel.ui.theme.GuardianPrimary

@Composable
fun GuardianCard(
    title: String,
    modifier: Modifier = Modifier,
    badgeText: String? = null,
    badgeColor: Color = GuardianPrimary,
    content: @Composable ColumnScope.() -> Unit,
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = GuardianCard),
        border = BorderStroke(1.dp, GuardianBorder),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = GuardianForeground,
                    modifier = Modifier.weight(1f),
                )
                if (badgeText != null) {
                    StatusPill(text = badgeText, color = badgeColor)
                }
            }
            content()
        }
    }
}

@Composable
fun StatusPill(
    text: String,
    color: Color,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        color = color.copy(alpha = 0.16f),
        border = BorderStroke(1.dp, color.copy(alpha = 0.55f)),
    ) {
        Text(
            text = text,
            color = color,
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}

@Composable
fun KeyValueRow(
    label: String,
    value: String,
    valueColor: Color = GuardianForeground,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = GuardianMuted,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Medium,
            color = valueColor,
        )
    }
}

@Composable
fun SrgbExactContainerCard(
    wideGamut: Boolean,
    hdrSupported: Boolean,
    hdrSdrRatio: Float?,
) {
    GuardianCard(
        title = "sRGB Exact Container (0 % Gamut-Stretch)",
        badgeText = if (hdrSupported) "HDR Redo" else "SDR",
        badgeColor = GuardianPrimary,
    ) {
        Text(
            text = "För bit-exakt färgåtergivning på Pixel 11 Pros Super Actua OLED: välj Inställningar → Skärm → Färger → \"Naturliga färger\" så att SDR förblir strikt i sRGB medan HDR10/Ultra HDR får full ljusstyrka.",
            style = MaterialTheme.typography.bodySmall,
            color = GuardianMuted,
        )
        KeyValueRow("Wide Color Gamut-yta", if (wideGamut) "Ja (Display P3 / BT.2020)" else "Standard sRGB")
        KeyValueRow(
            "HDR/SDR Headroom",
            if (hdrSdrRatio != null) "${"%.2f".format(hdrSdrRatio)}x över SDR-vitt" else "Ej rapporterad",
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = "Referensrutor: Primärer (sRGB 100 %) & 1–5 % skuggsteg",
            style = MaterialTheme.typography.labelSmall,
            color = GuardianMuted,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            val swatches = listOf(
                Color(0xFFFF0000) to "R",
                Color(0xFF00FF00) to "G",
                Color(0xFF0000FF) to "B",
                Color(0xFFFFFFFF) to "100%",
                Color(0xFF808080) to "50%",
                Color(0xFF141414) to "5%",
                Color(0xFF050505) to "1%",
            )
            for ((col, lbl) in swatches) {
                Column(
                    modifier = Modifier.weight(1f),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(28.dp)
                            .background(col, RoundedCornerShape(6.dp))
                            .border(1.dp, GuardianBorder, RoundedCornerShape(6.dp)),
                    )
                    Text(
                        text = lbl,
                        style = MaterialTheme.typography.labelSmall,
                        color = GuardianMuted,
                    )
                }
            }
        }
    }
}

@Composable
fun GuardianTabIcon(index: Int, color: Color) {
    Canvas(modifier = Modifier.size(20.dp)) {
        val w = size.width
        val h = size.height
        val stroke = Stroke(width = w * 0.11f, cap = StrokeCap.Round, join = StrokeJoin.Round)
        when (index) {
            0 -> { // Shield
                val path = Path().apply {
                    moveTo(w * 0.5f, h * 0.08f)
                    lineTo(w * 0.88f, h * 0.24f)
                    lineTo(w * 0.84f, h * 0.62f)
                    lineTo(w * 0.5f, h * 0.92f)
                    lineTo(w * 0.16f, h * 0.62f)
                    lineTo(w * 0.12f, h * 0.24f)
                    close()
                }
                drawPath(path, color = color, style = stroke)
            }
            1 -> { // Integrity / Lock-chip
                drawRoundRect(
                    color = color,
                    topLeft = Offset(w * 0.2f, h * 0.42f),
                    size = androidx.compose.ui.geometry.Size(w * 0.6f, h * 0.46f),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(w * 0.1f, w * 0.1f),
                    style = stroke,
                )
                drawArc(
                    color = color,
                    startAngle = 180f,
                    sweepAngle = 180f,
                    useCenter = false,
                    topLeft = Offset(w * 0.3f, h * 0.12f),
                    size = androidx.compose.ui.geometry.Size(w * 0.4f, h * 0.5f),
                    style = stroke,
                )
            }
            2 -> { // Pixel Lab / Waveform
                val path = Path().apply {
                    moveTo(w * 0.08f, h * 0.55f)
                    lineTo(w * 0.28f, h * 0.55f)
                    lineTo(w * 0.42f, h * 0.2f)
                    lineTo(w * 0.58f, h * 0.82f)
                    lineTo(w * 0.72f, h * 0.55f)
                    lineTo(w * 0.92f, h * 0.55f)
                }
                drawPath(path, color = color, style = stroke)
            }
            3 -> { // NAS Bridge / Stacked server
                drawRoundRect(
                    color = color,
                    topLeft = Offset(w * 0.14f, h * 0.16f),
                    size = androidx.compose.ui.geometry.Size(w * 0.72f, h * 0.28f),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(w * 0.08f, w * 0.08f),
                    style = stroke,
                )
                drawRoundRect(
                    color = color,
                    topLeft = Offset(w * 0.14f, h * 0.56f),
                    size = androidx.compose.ui.geometry.Size(w * 0.72f, h * 0.28f),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(w * 0.08f, w * 0.08f),
                    style = stroke,
                )
            }
            else -> { // Modules / Grid
                val s = w * 0.32f
                val pad = w * 0.14f
                val gap = w * 0.54f
                drawRect(color, Offset(pad, pad), androidx.compose.ui.geometry.Size(s, s), style = stroke)
                drawRect(color, Offset(gap, pad), androidx.compose.ui.geometry.Size(s, s), style = stroke)
                drawRect(color, Offset(pad, gap), androidx.compose.ui.geometry.Size(s, s), style = stroke)
                drawRect(color, Offset(gap, gap), androidx.compose.ui.geometry.Size(s, s), style = stroke)
            }
        }
    }
}
