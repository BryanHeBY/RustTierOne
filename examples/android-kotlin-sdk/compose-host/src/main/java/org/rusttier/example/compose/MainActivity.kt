package org.rusttier.example.compose

import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Button
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import org.rusttier.android.RustTierAndroidRoutePlanner
import org.rusttier.android.sdkui.HostedRouteReviewMapper
import org.rusttier.android.ui.RouteReviewDialog
import org.rusttier.android.ui.RustTierTheme
import org.rusttier.example.checkHostedSdk

class MainActivity : ComponentActivity() {
    override fun onResume() {
        super.onResume()
        val consent = checkHostedSdk()
        setContent {
            RustTierTheme {
                Surface {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        if (consent != null) {
                            Button(onClick = { startActivity(consent) }) {
                                Text("Request VPN permission to check the RustTier SDK")
                            }
                        } else {
                            var showReview by remember { mutableStateOf(true) }
                            Button(onClick = { showReview = true }) { Text("Review sample routes") }
                            if (showReview) {
                                RouteReviewDialog(
                                    state = remember { sampleRoutes() },
                                    onConfirm = { showReview = false },
                                    onCancel = { showReview = false },
                                    onRetry = {},
                                )
                            }
                            LaunchedEffect(Unit) { Log.i("RustTierSample", "$packageName JNI OK") }
                        }
                    }
                }
            }
        }
    }

    // Preview synthetic routes only. Confirmation never installs a route.
    private fun sampleRoutes() = HostedRouteReviewMapper.fromPlan(
        context = this,
        networkId = "aabbccddee000001",
        networkName = "Example network",
        result = RustTierAndroidRoutePlanner.plan(
            assignedAddresses = listOf("192.0.2.42/24"),
            admittedRoutes = listOf("192.0.2.0/24"),
            physicalPreferredRoutes = emptyList(),
            physicalAddresses = emptyList(),
        ),
    )
}
