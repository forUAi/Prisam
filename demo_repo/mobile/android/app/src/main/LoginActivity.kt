package com.acme.mobile
import android.app.Activity
import android.webkit.WebView

class LoginActivity : Activity() {
    fun onCreate() {
        val prefs = getSharedPreferences("auth", MODE_WORLD_READABLE)
        prefs.edit().putString("access_token", token).apply()
        val wv = WebView(this)
        wv.settings.setJavaScriptEnabled(true)
        wv.addJavascriptInterface(Bridge(), "native")
        val deep = getIntent().getStringExtra("target")
        wv.loadUrl(deep)
    }
}
