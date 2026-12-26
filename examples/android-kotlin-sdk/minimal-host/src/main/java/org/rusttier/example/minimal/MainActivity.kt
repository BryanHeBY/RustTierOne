package org.rusttier.example.minimal

import android.app.Activity
import android.util.Log
import android.view.Gravity
import android.widget.Button
import android.widget.TextView
import org.rusttier.example.checkHostedSdk

class MainActivity : Activity() {
    override fun onResume() {
        super.onResume()
        val consent = checkHostedSdk()
        if (consent != null) {
            setContentView(Button(this).apply {
                text = "Request VPN permission to check the RustTier SDK"
                setOnClickListener { startActivity(consent) }
            })
            return
        }
        setContentView(TextView(this).apply {
            gravity = Gravity.CENTER
            text = "RustTier JNI call and callback succeeded."
        })
        Log.i("RustTierSample", "$packageName JNI OK")
    }
}
