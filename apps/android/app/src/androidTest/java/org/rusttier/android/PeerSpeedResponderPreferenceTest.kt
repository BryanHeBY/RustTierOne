package org.rusttier.android

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PeerSpeedResponderPreferenceTest {
    @Test
    fun defaultsOnAndRestoresExplicitChoiceFromStorage() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext
        val file = "test-peer-speed-responder"
        fun newContext(): Context = object : ContextWrapper(app) {
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences {
                require(name == PeerSpeedResponderPreference.FILE)
                return app.getSharedPreferences(file, mode)
            }
        }
        val storage = app.getSharedPreferences(file, Context.MODE_PRIVATE)
        storage.edit().clear().commit()
        try {
            assertTrue(PeerSpeedResponderPreference.load(newContext()))
            PeerSpeedResponderPreference.save(newContext(), false)
            assertFalse(PeerSpeedResponderPreference.load(newContext()))
            PeerSpeedResponderPreference.save(newContext(), true)
            assertTrue(PeerSpeedResponderPreference.load(newContext()))
        } finally {
            storage.edit().clear().commit()
        }
    }
}
