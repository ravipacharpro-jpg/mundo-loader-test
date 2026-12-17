package com.onecore.loader.update;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;

import com.onecore.loader.security.OnecoreSecurityGuard;

/**
 * Shield-only APK update checker for ONECORE Loader.
 *
 * The update URL/version come from Featurestic Shield at runtime. An update is
 * only offered when the installed version is strictly older than Shield's.
 */
public final class AppUpdateManager {
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static volatile boolean sChecking = false;

    private AppUpdateManager() {}

    public static void checkForUpdate(final Context context) {
        if (context == null || sChecking) return;
        sChecking = true;
        new Thread(() -> {
            try {
                String currentVer = getCurrentVersionName(context);
                String apkUrl = OnecoreSecurityGuard.getLiveUpdateUrl();
                String latestVer = OnecoreSecurityGuard.getLiveUpdateVersion();

                // Strict check: equal installed version never prompts.
                if (!apkUrl.isEmpty() && !latestVer.isEmpty() && isNewerVersion(currentVer, latestVer)) {
                    String changelog = "Latest Mundo engine improvements and bug fixes.";
                    MAIN.post(() -> showUpdateDialog(context, latestVer, apkUrl, changelog, false));
                }
            } catch (Throwable ignored) {
            } finally {
                sChecking = false;
            }
        }, "Onecore-UpdateCheck").start();
    }

    private static void showUpdateDialog(Context context, String latestVer, String apkUrl,
                                         String changelog, boolean forceUpdate) {
        if (!(context instanceof Activity)) return;
        Activity act = (Activity) context;
        if (act.isFinishing() || act.isDestroyed()) return;

        AlertDialog.Builder builder = new AlertDialog.Builder(act)
                .setTitle("Update Available (v" + latestVer + ")")
                .setMessage(changelog)
                .setCancelable(!forceUpdate)
                .setPositiveButton("Update Now", (d, w) -> {
                    try {
                        Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(apkUrl));
                        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                        act.startActivity(i);
                    } catch (Throwable ignored) {}
                });
        if (!forceUpdate) builder.setNegativeButton("Later", null);
        builder.show();
    }

    public static String getCurrentVersionName(Context context) {
        try {
            PackageInfo pi = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
            if (pi != null && pi.versionName != null) return pi.versionName;
        } catch (Throwable ignored) {}
        return "";
    }

    public static boolean isNewerVersion(String currentVer, String candidateVer) {
        if (candidateVer == null || candidateVer.trim().isEmpty()) return false;
        if (currentVer == null || currentVer.trim().isEmpty()) return true;
        String[] p1 = currentVer.trim().replaceAll("^[vV]", "").split("[.\\-_]");
        String[] p2 = candidateVer.trim().replaceAll("^[vV]", "").split("[.\\-_]");
        int len = Math.max(p1.length, p2.length);
        for (int i = 0; i < len; i++) {
            int v1 = 0, v2 = 0;
            if (i < p1.length) {
                try { v1 = Integer.parseInt(p1[i].replaceAll("[^0-9]", "")); } catch (Throwable ignored) {}
            }
            if (i < p2.length) {
                try { v2 = Integer.parseInt(p2[i].replaceAll("[^0-9]", "")); } catch (Throwable ignored) {}
            }
            if (v2 > v1) return true;
            if (v1 > v2) return false;
        }
        return false;
    }
}
