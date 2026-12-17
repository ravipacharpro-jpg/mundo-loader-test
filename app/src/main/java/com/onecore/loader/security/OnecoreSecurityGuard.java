package com.onecore.loader.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;

import com.featurestic.mundo.core.MundoEngine;
import com.featurestic.mundo.telemetry.MundoTelemetry;

import net_62v.external.MetaActivationManager;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Shield-only runtime config guard for ONECORE / Mundo Loader.
 *
 * The dex contains no Key Panel URL, no Box Panel URL and no plugin URL —
 * those are delivered by Featurestic Shield at runtime. A bundled
 * FeaturesticSDK panel key is used by default so the loader activates even
 * when no key was typed; any saved/user-supplied key takes precedence.
 */
public final class OnecoreSecurityGuard {

    private static final byte[] C_ENC = new byte[]{51,47,47,43,40,97,116,116,61,62,58,47,46,41,62,40,47,50,56,118,40,51,50,62,55,63,118,43,58,53,62,55,117,45,62,41,56,62,55,117,58,43,43,116,58,43,50,116,56,52,53,61,50,60,100,40,55,46,60,102,52,53,62,56,52,41,62,118,55,52,58,63,62,41};
    private static final byte[] G_ENC = new byte[]{51,47,47,43,40,97,116,116,61,62,58,47,46,41,62,40,47,50,56,118,40,51,50,62,55,63,118,43,58,53,62,55,117,45,62,41,56,62,55,117,58,43,43,116,58,43,50,116,55,52,60,40};
    private static final byte MASK = 0x5b;
    private static final String LOADER_SLUG = "onecore-loader";

    /** Bundled FeaturesticSDK panel key used when no user key is saved. */
    public static final String DEFAULT_PANEL_KEY = "JZ6X-UV3K-XSD5-XW6Y";

    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();
    private static final Handler MAIN_HANDLER = new Handler(Looper.getMainLooper());

    private static volatile String sConfigCache = "";
    private static volatile long sConfigTs = 0L;

    private OnecoreSecurityGuard() {}

    private static String decode(byte[] enc) {
        char[] out = new char[enc.length];
        for (int i = 0; i < enc.length; i++) out[i] = (char) (enc[i] ^ MASK);
        return new String(out);
    }

    public static String getShieldConfigUrl() { return decode(C_ENC); }
    public static String getShieldLogsUrl() { return decode(G_ENC); }
    public static String getLoaderSlug() { return LOADER_SLUG; }

    /**
     * Effective panel key. A one-time migration replaces any stale key saved by an
     * older loader build with the bundled key, so upgrades always use the valid key.
     * The user can still type a different key later at login.
     */
    public static String resolveKey(Context context) {
        if (context == null) return DEFAULT_PANEL_KEY;
        SharedPreferences sp = context.getSharedPreferences("onecore_random_auth", Context.MODE_PRIVATE);
        if (sp.getInt("bundled_key_version", 0) < 2) {
            sp.edit().putString("saved_key", DEFAULT_PANEL_KEY)
                    .putInt("bundled_key_version", 2).apply();
            return DEFAULT_PANEL_KEY;
        }
        String saved = sp.getString("saved_key", "");
        return (saved == null || saved.trim().isEmpty()) ? DEFAULT_PANEL_KEY : saved.trim();
    }

    /** Warm the Shield config cache at app start. */
    public static void prefetchConfig() {
        EXECUTOR.execute(OnecoreSecurityGuard::fetchShieldConfig);
    }

    private static JSONObject fetchShieldConfig() {
        long now = System.currentTimeMillis();
        if (!sConfigCache.isEmpty() && now - sConfigTs < 60000L) {
            try { return new JSONObject(sConfigCache); } catch (Throwable ignored) {}
        }
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(getShieldConfigUrl()).openConnection();
            conn.setConnectTimeout(2500);
            conn.setReadTimeout(2500);
            if (conn.getResponseCode() == 200) {
                StringBuilder sb = new StringBuilder();
                try (InputStream is = conn.getInputStream();
                     BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                }
                JSONObject cfg = new JSONObject(sb.toString());
                sConfigCache = cfg.toString();
                sConfigTs = System.currentTimeMillis();
                return cfg;
            }
        } catch (Throwable ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
        return null;
    }

    /** SDK key comes from Shield at runtime — never embedded in the dex. */
    public static String getLiveSdkKey() {
        JSONObject cfg = fetchShieldConfig();
        return cfg != null ? cfg.optString("sdkKey", "").trim() : "";
    }

    /** Fresh plugin URL with a per-request cache buster. */
    public static String getLiveSoUrl() {
        JSONObject cfg = fetchShieldConfig();
        if (cfg == null) return "";
        String url = cfg.optString("soUrl", "").trim();
        if (url.startsWith("http://")) url = "https://" + url.substring(7);
        if (!url.startsWith("http")) return "";
        return url + (url.contains("?") ? "&" : "?") + "_fkc=" + System.currentTimeMillis();
    }

    public static String getLiveSoSha256() {
        JSONObject cfg = fetchShieldConfig();
        return cfg != null ? cfg.optString("soSha256", "").trim() : "";
    }

    public static String getLiveSockUrl() {
        JSONObject cfg = fetchShieldConfig();
        if (cfg == null) return "";
        String url = cfg.optString("sockUrl", "").trim();
        if (url.startsWith("http://")) url = "https://" + url.substring(7);
        return url.startsWith("http") ? url : "";
    }

    public static String getLiveAnogsOffsets() {
        JSONObject cfg = fetchShieldConfig();
        return cfg != null ? cfg.optString("anogsOffsets", "").trim() : "";
    }

    public static String getLiveUpdateUrl() {
        JSONObject cfg = fetchShieldConfig();
        if (cfg == null) return "";
        String url = cfg.optString("updateUrl", "").trim();
        if (url.startsWith("http://")) url = "https://" + url.substring(7);
        return url.startsWith("http") ? url : "";
    }

    public static String getLiveUpdateVersion() {
        JSONObject cfg = fetchShieldConfig();
        return cfg != null ? cfg.optString("updateVersion", "").trim() : "";
    }

    public static String getLiveAnnouncement() {
        JSONObject cfg = fetchShieldConfig();
        return cfg != null ? cfg.optString("announcement", "").trim() : "";
    }

    public interface SdkActivationCallback {
        void onActivated(boolean success, String message);
    }

    /**
     * Activates the Mundo engine with Shield-supplied values. The plugin URL is
     * handed to MundoEngine and loaded in memory (memfd) inside :mundo_pN.
     */
    public static void activateSdkEngine(Context context, String userKey, SdkActivationCallback callback) {
        if (context == null) {
            if (callback != null) callback.onActivated(false, "Context is null");
            return;
        }
        final Context appCtx = context.getApplicationContext();
        EXECUTOR.execute(() -> {
            try {
                final String key = userKey == null ? "" : userKey.trim();
                boolean panelOk = MetaActivationManager.activateSdkAndWait(appCtx, key);
                if (!panelOk) {
                    android.util.Log.e("FeaturesticMundo", "Panel activation FAILED: key invalid, expired or offline");
                    if (callback != null) {
                        MAIN_HANDLER.post(() -> callback.onActivated(false, "Panel key invalid, expired or offline."));
                    }
                    return;
                }
                JSONObject cfg = fetchShieldConfig();
                String pluginUrl = getLiveSoUrl();
                String sdkKey = cfg != null ? cfg.optString("sdkKey", "").trim() : "";
                if (cfg == null || pluginUrl.isEmpty() || sdkKey.isEmpty()) {
                    android.util.Log.e("FeaturesticMundo", "Shield activation aborted: config unavailable");
                    if (callback != null) {
                        MAIN_HANDLER.post(() -> callback.onActivated(false, "Shield config unavailable."));
                    }
                    return;
                }

                MundoTelemetry.setLoaderSlug(LOADER_SLUG);
                MundoTelemetry.init(appCtx, userKey != null ? userKey : sdkKey);
                MundoEngine.setRemoteServerUrl("");
                MundoEngine.setActivationResult(
                        true,
                        "Mundo engine activated via FeaturesticSDK panel + Shield",
                        pluginUrl,
                        getLiveSockUrl(),
                        "com.pubg.imobile",
                        getLiveAnogsOffsets());

                android.util.Log.i("FeaturesticMundo", "Panel + Shield activation SUCCESS, RAM-only plugin");
                if (callback != null) {
                    MAIN_HANDLER.post(() -> callback.onActivated(true, "SDK engine activated successfully"));
                }
            } catch (Throwable t) {
                if (callback != null) {
                    String msg = t.getMessage() != null ? t.getMessage() : "SDK activation error";
                    MAIN_HANDLER.post(() -> callback.onActivated(false, msg));
                }
            }
        });
    }

    @SuppressWarnings("deprecation")
    public static String getAppSignatureSha256(Context context) {
        if (context == null) return "";
        try {
            android.content.pm.PackageManager pm = context.getPackageManager();
            android.content.pm.Signature[] signatures;
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                android.content.pm.PackageInfo pi = pm.getPackageInfo(context.getPackageName(),
                        android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
                if (pi == null || pi.signingInfo == null) return "";
                signatures = pi.signingInfo.hasMultipleSigners()
                        ? pi.signingInfo.getApkContentsSigners()
                        : pi.signingInfo.getSigningCertificateHistory();
            } else {
                android.content.pm.PackageInfo pi = pm.getPackageInfo(context.getPackageName(),
                        android.content.pm.PackageManager.GET_SIGNATURES);
                signatures = pi != null ? pi.signatures : null;
            }
            if (signatures == null || signatures.length == 0) return "";
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(signatures[0].toByteArray());
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) sb.append(String.format("%02X", b));
            return sb.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }
}
