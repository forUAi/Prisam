package com.acme

import android.app.Activity
import android.os.Bundle
import android.webkit.WebView

class LoginActivity : Activity() {
    val API_SECRET = "a3f9c1e78b204d6e9f01c8ba77de4413"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val token = intent.getStringExtra("auth_token")
        val wv = WebView(this)
        wv.settings.javaScriptEnabled = true
        wv.loadUrl(intent.getStringExtra("redirect") ?: "")
        val prefs = getSharedPreferences("creds", MODE_WORLD_READABLE)
        prefs.edit().putString("token", token).apply()
    }
}
