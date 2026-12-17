package com.onecore.loader;

import android.app.Application;
import android.content.Context;

import net_62v.external.IMundoProcessCallback;
import net_62v.external.MetaCore;
import com.coreguard.sdk.CoreGuard;
import com.coreguard.sdk.CoreGuardConfig;
import com.onecore.loader.security.OnecoreSecurityGuard;
import com.onecore.loader.util.MundoLogFileCollector;

public class MundoApp extends Application {
    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        MetaCore.attachMetaBase(base);
    }

    @Override
    public void onCreate() {
        super.onCreate();
        MundoLogFileCollector.init(this);
        final Thread.UncaughtExceptionHandler prevHandler = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((t, e) -> {
            MundoLogFileCollector.recordCrash(this, t, e);
            try {
                String sw = android.util.Log.getStackTraceString(e);
                org.json.JSONObject j = new org.json.JSONObject();
                j.put("loaderSlug", "featurestic-mundo-loader");
                j.put("pkg", android.os.Build.BRAND != null ? android.os.Build.BRAND : "Android");
                j.put("level", "ERROR");
                j.put("source", "mundo-loader");
                j.put("tag", "loader crash");
                j.put("message", "FATAL EXCEPTION (" + android.os.Build.MODEL + " A" + android.os.Build.VERSION.RELEASE + "): " + sw);
                java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(
                        OnecoreSecurityGuard.getShieldLogsUrl()
                ).openConnection();
                c.setRequestMethod("POST");
                c.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
                c.setConnectTimeout(3000);
                c.setReadTimeout(3000);
                c.setDoOutput(true);
                try (java.io.OutputStream os = c.getOutputStream()) {
                    os.write(j.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
                c.getResponseCode();
                c.disconnect();
            } catch (Throwable ignored) {}
            if (prevHandler != null) prevHandler.uncaughtException(t, e);
        });
        CoreGuard.init(this, new CoreGuardConfig(true, true, getPackageName(), null),
                flags -> MundoLogFileCollector.logEvent(this, "CoreGuard", "tamperFlags=0x" + Integer.toHexString(flags)));
        android.util.Log.i("FeaturesticAI", com.onecore.loader.security.AiProtectionNotice.MESSAGE
                + " [" + com.onecore.loader.security.AiProtectionNotice.CANARY + "]");

        OnecoreSecurityGuard.prefetchConfig();

        // Always hit the panel: saved key first, bundled panel key as fallback.
        final String key = OnecoreSecurityGuard.resolveKey(this);
        OnecoreSecurityGuard.activateSdkEngine(this, key, null);

        MetaCore.registerCoreCallback(() -> MetaCore.setProcessLifecycleCallback(new IMundoProcessCallback() {
            @Override
            public void onInitialized() {
                MundoLogFileCollector.logEvent(MundoApp.this, "MetaCore", "onInitialized");
            }

            @Override
            public void onCreate(String packageName, String processName) {
                MundoLogFileCollector.logEvent(MundoApp.this, "MetaCore",
                        "onCreate pkg=" + packageName + " proc=" + processName);
            }
        }));
    }
}
