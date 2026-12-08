package com.keyhaven.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.window.layout.FoldingFeature
import androidx.window.layout.WindowLayoutInfo

enum class FoldPosture {
    FoldedCover,
    UnfoldedDualPane,
}

data class FoldLayoutSpec(
    val posture: FoldPosture,
    val hingeGapDp: Dp,
)

fun computeFoldLayoutSpec(windowWidthDp: Dp, layoutInfo: WindowLayoutInfo?): FoldLayoutSpec {
    val foldFeature = layoutInfo?.displayFeatures?.filterIsInstance<FoldingFeature>()?.firstOrNull()
    val hasVerticalHinge = foldFeature?.orientation == FoldingFeature.Orientation.VERTICAL
    val hingeDp = if (foldFeature != null && foldFeature.isSeparating) 24.dp else 12.dp
    return if (hasVerticalHinge || windowWidthDp >= 600.dp) {
        FoldLayoutSpec(posture = FoldPosture.UnfoldedDualPane, hingeGapDp = hingeDp)
    } else {
        FoldLayoutSpec(posture = FoldPosture.FoldedCover, hingeGapDp = 0.dp)
    }
}

@Composable
fun AdaptiveFoldScaffold(
    spec: FoldLayoutSpec,
    hasSelectedItem: Boolean,
    listPane: @Composable () -> Unit,
    detailPane: @Composable () -> Unit,
) {
    when (spec.posture) {
        FoldPosture.FoldedCover -> {
            Box(modifier = Modifier.fillMaxSize()) {
                if (hasSelectedItem) {
                    detailPane()
                } else {
                    listPane()
                }
            }
        }
        FoldPosture.UnfoldedDualPane -> {
            Row(modifier = Modifier.fillMaxSize()) {
                Box(modifier = Modifier.weight(0.45f).fillMaxHeight()) {
                    listPane()
                }
                Spacer(modifier = Modifier.width(spec.hingeGapDp))
                Box(modifier = Modifier.weight(0.55f).fillMaxHeight()) {
                    detailPane()
                }
            }
        }
    }
}
