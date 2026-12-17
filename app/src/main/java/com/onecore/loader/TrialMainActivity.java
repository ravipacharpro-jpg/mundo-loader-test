package com.onecore.loader;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Outline;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewOutlineProvider;
import android.view.Window;
import android.view.WindowManager;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.featurestic.mundo.core.MundoEngine;
import com.featurestic.mundo.telemetry.MundoTelemetry;
import com.onecore.loader.security.OnecoreSecurityGuard;
import com.onecore.loader.util.LocalSoRamServer;
import com.onecore.loader.util.ObbSetup;

import net_62v.external.MetaActivationManager;
import net_62v.external.MetaActivityManager;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

public class TrialMainActivity extends Activity {

    private static final int REQ_PICK_SO = 5001;
    private static final String TARGET_PKG = "com.pubg.imobile";
    private static final String SHIELD_CONFIG_URL = "https://featurestic-shield-panel.vercel.app/api/config?slug=featurestic-mundo-loader";

    private TextView tvSoStatus;
    private TextView tvObbStatus;
    private TextView btnClearSo;
    private TextView btnUploadSo;
    private TextView btnStartGame;
    private ProgressBar progressBar;

    private volatile String mRamSoUrl = "";
    private volatile String mSdkKey = "";
    private volatile String mPanelError = "";
    private volatile String mAnogsOffsets = "0x2191B0,0x302D18,0x3B6E2C,0x3379F0,0x3251F4";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String saved = getSharedPreferences("onecore_random_auth", MODE_PRIVATE).getString("saved_key", "");
        if (saved != null && !saved.isEmpty()) mSdkKey = saved;
        String intentKey = getIntent().getStringExtra("license_key");
        if (intentKey != null && !intentKey.isEmpty()) mSdkKey = intentKey;
        if (mSdkKey.isEmpty()) mSdkKey = OnecoreSecurityGuard.resolveKey(this);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS, WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS);
        getWindow().setStatusBarColor(Color.TRANSPARENT);

        buildAppleUi();
        fetchShieldSdkConfig();
        restoreSavedSo();
        refreshObbStatus();
    }

    private void buildAppleUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable rootBg = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{Color.parseColor("#0A1628"), Color.parseColor("#000000"), Color.parseColor("#000000")});
        root.setBackground(rootBg);
        root.setPadding(dp(20), dp(50), dp(20), dp(26));

        ScrollView scroll = new ScrollView(this);
        scroll.setVerticalScrollBarEnabled(false);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout topCol = new LinearLayout(this);
        topCol.setOrientation(LinearLayout.VERTICAL);
        topCol.setGravity(Gravity.CENTER_HORIZONTAL);

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.app_logo);
        logo.setScaleType(ImageView.ScaleType.CENTER_CROP);
        logo.setClipToOutline(true);
        logo.setOutlineProvider(new ViewOutlineProvider() {
            @Override
            public void getOutline(View view, Outline outline) {
                outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), dp(24));
            }
        });
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(86), dp(86));
        logoLp.bottomMargin = dp(14);
        logo.setLayoutParams(logoLp);
        topCol.addView(logo);

        TextView title = new TextView(this);
        title.setText("FeaturesticMundoLoader");
        title.setTextColor(Color.WHITE);
        title.setTextSize(25);
        title.setLetterSpacing(-0.02f);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        title.setGravity(Gravity.CENTER);
        topCol.addView(title);

        TextView sub = new TextView(this);
        sub.setText("FeaturesticMundoSDK  |  RAM-Only Trial");
        sub.setTextColor(Color.parseColor("#38BDF8"));
        sub.setTextSize(13);
        sub.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        subLp.topMargin = dp(4);
        subLp.bottomMargin = dp(18);
        sub.setLayoutParams(subLp);
        topCol.addView(sub);

        // Prominent Join Channel Card
        LinearLayout channelCard = makeGlassCard("#0F233D", "#1D4ED8");
        LinearLayout.LayoutParams chLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        chLp.bottomMargin = dp(14);
        channelCard.setLayoutParams(chLp);
        channelCard.setOnClickListener(v -> openUrl("https://t.me/FeaturesticLeaks"));

        TextView chTitle = new TextView(this);
        chTitle.setText("Join Channel  -  @FeaturesticLeaks");
        chTitle.setTextColor(Color.parseColor("#60A5FA"));
        chTitle.setTextSize(16);
        chTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        channelCard.addView(chTitle);

        TextView chDesc = new TextView(this);
        chDesc.setText("Open-source loaders, SDKs, mod-making resources, and latest updates are shared in our channel.");
        chDesc.setTextColor(Color.parseColor("#CBD5E1"));
        chDesc.setTextSize(12);
        chDesc.setPadding(0, dp(5), 0, dp(10));
        channelCard.addView(chDesc);

        TextView chBtn = makeAppleButton("Join Telegram Channel", "#0A84FF", "#FFFFFF",
                () -> openUrl("https://t.me/FeaturesticLeaks"));
        chBtn.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(42)));
        channelCard.addView(chBtn);
        topCol.addView(channelCard);

        // Colorful Status Card (Game OBB + Plugin .so with Apple X button)
        LinearLayout statusCard = makeGlassCard("#141923", "#263142");

        LinearLayout obbRow = new LinearLayout(this);
        obbRow.setOrientation(LinearLayout.HORIZONTAL);
        obbRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView obbLabel = makeLabel("Game OBB", "#38BDF8");
        tvObbStatus = makeBadge("Checking...", "#0C2D48", "#38BDF8");
        obbRow.addView(obbLabel, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        obbRow.addView(tvObbStatus);
        statusCard.addView(obbRow);

        statusCard.addView(makeDivider());

        LinearLayout soRow = new LinearLayout(this);
        soRow.setOrientation(LinearLayout.HORIZONTAL);
        soRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView soLabel = makeLabel("Plugin .so", "#A78BFA");
        tvSoStatus = makeBadge("Not uploaded", "#2D2114", "#FBBF24");
        btnClearSo = makeCrossButton();
        btnClearSo.setVisibility(View.GONE);
        soRow.addView(soLabel, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        soRow.addView(tvSoStatus);
        soRow.addView(btnClearSo);
        statusCard.addView(soRow);

        topCol.addView(statusCard);

        // About SDK & Buy SDK Card
        LinearLayout sdkCard = makeGlassCard("#111827", "#1F2937");
        LinearLayout.LayoutParams sdkLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        sdkLp.topMargin = dp(14);
        sdkCard.setLayoutParams(sdkLp);

        TextView sdkTitle = new TextView(this);
        sdkTitle.setText("About FeaturesticMundoSDK");
        sdkTitle.setTextColor(Color.WHITE);
        sdkTitle.setTextSize(15);
        sdkTitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        sdkCard.addView(sdkTitle);

        TextView sdkDesc = new TextView(this);
        sdkDesc.setText("Zero-copy Android 10-16 virtualization with RAM-only .so loading, auto OBB sync, and CoreGuard anti-tamper protection.");
        sdkDesc.setTextColor(Color.parseColor("#9CA3AF"));
        sdkDesc.setTextSize(12);
        sdkDesc.setPadding(0, dp(6), 0, dp(12));
        sdkCard.addView(sdkDesc);

        TextView btnBuy = makeAppleButton("Buy SDK  -  @FeaturesticOwner", "#1C2E4A", "#38BDF8",
                () -> openUrl("https://t.me/FeaturesticOwner"));
        btnBuy.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(44)));
        sdkCard.addView(btnBuy);
        topCol.addView(sdkCard);

        scroll.addView(topCol);
        root.addView(scroll);

        // Bottom Apple Frosted Action Dock
        LinearLayout bottomDock = makeGlassCard("#161618", "#2C2C2E");
        LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        bLp.topMargin = dp(12);
        bottomDock.setLayoutParams(bLp);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setIndeterminate(true);
        progressBar.setVisibility(View.GONE);
        LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(4));
        pLp.bottomMargin = dp(10);
        progressBar.setLayoutParams(pLp);
        bottomDock.addView(progressBar);

        btnUploadSo = makeAppleButton("Upload Your .so", "#2C2C2E", "#38BDF8", () -> {
            Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            pick.addCategory(Intent.CATEGORY_OPENABLE);
            pick.setType("*/*");
            startActivityForResult(pick, REQ_PICK_SO);
        });
        LinearLayout.LayoutParams uLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(50));
        uLp.bottomMargin = dp(8);
        btnUploadSo.setLayoutParams(uLp);
        bottomDock.addView(btnUploadSo);

        btnStartGame = makeAppleButton("Start Game", "#0A84FF", "#FFFFFF", this::onStartGameClicked);
        LinearLayout.LayoutParams sLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(52));
        sLp.bottomMargin = dp(8);
        btnStartGame.setLayoutParams(sLp);
        bottomDock.addView(btnStartGame);

        TextView btnClearLogins = makeAppleButton("Clear Saved Logins", "#1F2937", "#F87171", this::onClearLoginsClicked);
        btnClearLogins.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(46)));
        bottomDock.addView(btnClearLogins);

        root.addView(bottomDock);
        setContentView(root);
    }

    /** Waits for the async panel check started in MundoApp.onCreate. */
    private boolean awaitPanelActivation() {
        long deadline = System.currentTimeMillis() + 12000;
        while (System.currentTimeMillis() < deadline) {
            if (MetaActivationManager.getActivationStatus()) { mPanelError = ""; return true; }
            String m = MetaActivationManager.getActivationMessage();
            if (m != null && !m.isEmpty() && !m.contains("verified")) { mPanelError = m; return false; }
            try { Thread.sleep(120); } catch (InterruptedException ignored) { return false; }
        }
        mPanelError = MetaActivationManager.getActivationMessage();
        if (mPanelError == null || mPanelError.isEmpty()) mPanelError = "panel timeout";
        return false;
    }

    private String panelFailureText() {
        String m = MetaActivationManager.getActivationMessage();
        if (m == null || m.isEmpty()) m = mPanelError;
        return "Panel: " + (m == null || m.isEmpty() ? "not activated" : m);
    }

    private void restoreSavedSo() {
        new Thread(() -> {
            if (!awaitPanelActivation()) {
                runOnUiThread(() -> {
                    tvSoStatus.setText(panelFailureText());
                    styleBadge(tvSoStatus, "#3A1D1D", "#FF6B6B");
                });
                return;
            }
            String ramUrl = LocalSoRamServer.restoreSaved(this);
            if (ramUrl.isEmpty()) {
                // No user-picked .so yet: auto-load the bundled zerox mod.
                try {
                    ramUrl = LocalSoRamServer.loadFromAsset(this, "libzeroxauto.so");
                } catch (Throwable t) {
                    ramUrl = "";
                }
            }
            if (!ramUrl.isEmpty()) {
                mRamSoUrl = ramUrl;
                String name = LocalSoRamServer.getLoadedName();
                float mb = LocalSoRamServer.getLoadedSize() / (1024f * 1024f);
                applyMundoPlugin(ramUrl);
                runOnUiThread(() -> showLoadedSoUi(name, mb));
            }
        }).start();
    }

    private void applyMundoPlugin(String ramUrl) {
        if (!MetaActivationManager.getActivationStatus()) return; // no key -> no SDK
        try {
            MundoTelemetry.setLoaderSlug("featurestic-mundo-loader");
            MundoTelemetry.init(getApplicationContext(), mSdkKey);
            MundoEngine.setRemoteServerUrl("");
            MundoEngine.setActivationResult(MetaActivationManager.getActivationStatus(),
                    (ramUrl != null && !ramUrl.isEmpty()) ? "Trial .so loaded" : "Base SDK (no .so)",
                    ramUrl != null ? ramUrl : "", "", TARGET_PKG, mAnogsOffsets);
        } catch (Throwable ignored) {}
    }

    private void showLoadedSoUi(String name, float mb) {
        tvSoStatus.setText(String.format("%s (%.2f MB)", name, mb));
        styleBadge(tvSoStatus, "#143322", "#30D158");
        btnClearSo.setVisibility(View.VISIBLE);
        btnUploadSo.setText("Change .so (" + name + ")");
    }

    private void clearSavedSo() {
        LocalSoRamServer.clearSaved(this);
        mRamSoUrl = "";
        MundoEngine.setActivationResult(MetaActivationManager.getActivationStatus(),
                "Cleared", "", "", TARGET_PKG, mAnogsOffsets);
        tvSoStatus.setText("Not uploaded");
        styleBadge(tvSoStatus, "#2D2114", "#FBBF24");
        btnClearSo.setVisibility(View.GONE);
        btnUploadSo.setText("Upload Your .so");
        Toast.makeText(this, "Saved .so removed", Toast.LENGTH_SHORT).show();
    }

    private void fetchShieldSdkConfig() {
        new Thread(() -> {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(SHIELD_CONFIG_URL).openConnection();
                c.setConnectTimeout(6000);
                c.setReadTimeout(6000);
                if (c.getResponseCode() == 200) {
                    StringBuilder sb = new StringBuilder();
                    try (BufferedReader br = new BufferedReader(new InputStreamReader(c.getInputStream(), StandardCharsets.UTF_8))) {
                        String line;
                        while ((line = br.readLine()) != null) sb.append(line);
                    }
                    JSONObject j = new JSONObject(sb.toString());
                    String k = j.optString("sdkKey", "").trim();
                    if (mSdkKey.isEmpty() && !k.isEmpty()) mSdkKey = k;
                }
            } catch (Throwable ignored) {}
        }).start();
    }

    private void refreshObbStatus() {
        boolean ready = ObbSetup.isReady(this);
        tvObbStatus.setText(ready ? "Host OBB Ready" : "Auto-Copy Ready");
        styleBadge(tvObbStatus, ready ? "#143322" : "#0C2D48", ready ? "#30D158" : "#38BDF8");
    }

    private void onClearLoginsClicked() {
        new Thread(() -> {
            int removed = 0;
            try {
                // 1. Clear WebView cookies & storage (Google / Twitter / FB OAuth sessions)
                runOnUiThread(() -> {
                    try {
                        android.webkit.CookieManager cm = android.webkit.CookieManager.getInstance();
                        cm.removeAllCookies(null);
                        cm.flush();
                        android.webkit.WebStorage.getInstance().deleteAllData();
                    } catch (Throwable ignored) {}
                });

                // 2. Clear host WebView & virtual sandbox login/auth/token/prefs files
                // (never touches saved .so, license key, Paks, or OBB).
                java.io.File sandbox = new java.io.File(getFilesDir(), "mundo_sandbox");
                if (sandbox.exists()) {
                    removed += purgeLoginArtifacts(sandbox);
                }
                java.io.File hostWebView = new java.io.File(getDataDir(), "app_webview");
                if (hostWebView.exists()) {
                    removed += deleteRecursive(hostWebView);
                }

                // 3. Clear external game login/session files (keep Paks & OBB intact)
                java.io.File extFiles = getExternalFilesDir(null);
                if (extFiles != null) {
                    java.io.File saved = new java.io.File(extFiles, "UE4Game/ShadowTrackerExtra/ShadowTrackerExtra/Saved");
                    java.io.File[] targets = new java.io.File[]{
                            new java.io.File(extFiles, "login-identifier.txt"),
                            new java.io.File(saved, "SaveGames/loginInfoFile.json"),
                            new java.io.File(saved, "MMKV"),
                            new java.io.File(saved, "RoleInfo")
                    };
                    for (java.io.File f : targets) {
                        if (f.exists()) {
                            removed += deleteRecursive(f);
                        }
                    }
                }
            } catch (Throwable ignored) {}
            final int total = removed;
            runOnUiThread(() -> Toast.makeText(this,
                    "Cleared saved logins (" + total + " items). .so & Paks kept.",
                    Toast.LENGTH_LONG).show());
        }, "Mundo-ClearLogins").start();
    }

    private int purgeLoginArtifacts(java.io.File dir) {
        int count = 0;
        java.io.File[] children = dir.listFiles();
        if (children == null) return 0;
        for (java.io.File f : children) {
            String n = f.getName().toLowerCase(java.util.Locale.ROOT);
            if (f.isDirectory()) {
                if (n.contains("webview") || n.equals("shared_prefs") || n.equals("databases")
                        || n.contains("mmkv") || n.contains("auth") || n.contains("login")
                        || n.contains("account") || n.contains("google") || n.contains("twitter")
                        || n.contains("facebook") || n.contains("gcloud") || n.contains("imsdk")
                        || n.contains("msdk")) {
                    count += deleteRecursive(f);
                } else {
                    count += purgeLoginArtifacts(f);
                }
            } else {
                if (n.contains("login") || n.contains("auth") || n.contains("token")
                        || n.contains("cookie") || n.contains("account") || n.contains("google")
                        || n.contains("twitter") || n.contains("facebook") || n.contains("guest")
                        || n.contains("gcloud") || n.contains("imsdk") || n.contains("msdk")
                        || n.contains("session")) {
                    if (f.delete()) count++;
                }
            }
        }
        return count;
    }

    private int deleteRecursive(java.io.File f) {
        int count = 0;
        if (f.isDirectory()) {
            java.io.File[] children = f.listFiles();
            if (children != null) {
                for (java.io.File c : children) {
                    count += deleteRecursive(c);
                }
            }
        }
        if (f.delete()) count++;
        return count;
    }

    private void onStartGameClicked() {
        if (!MetaActivationManager.getActivationStatus()) {
            Toast.makeText(this, panelFailureText(), Toast.LENGTH_LONG).show();
            return;
        }
        if (!ObbSetup.hasAllFilesPermission(this)) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + getPackageName())));
            }
            return;
        }
        if (!Settings.canDrawOverlays(this)) {
            startActivity(new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                    Uri.parse("package:" + getPackageName())));
            return;
        }

        progressBar.setVisibility(View.VISIBLE);
        btnStartGame.setEnabled(false);
        btnStartGame.setText("Preparing OBB...");

        final long tStart = System.currentTimeMillis();
        new Thread(() -> {
            try {
                if (!ObbSetup.isReady(this)) {
                    ObbSetup.tryAutoCopy(this, null);
                }
                android.util.Log.i("FeaturesticMundo", "StartGame: OBB step " + (System.currentTimeMillis() - tStart) + "ms");
                applyMundoPlugin(mRamSoUrl);
                android.util.Log.i("FeaturesticMundo", "StartGame: plugin applied " + (System.currentTimeMillis() - tStart) + "ms");
                runOnUiThread(() -> {
                    progressBar.setVisibility(View.GONE);
                    btnStartGame.setEnabled(true);
                    btnStartGame.setText("Start Game");
                    android.util.Log.i("FeaturesticMundo", "StartGame: launchApp " + (System.currentTimeMillis() - tStart) + "ms");
                    MetaActivityManager.launchApp(TARGET_PKG);
                });
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    progressBar.setVisibility(View.GONE);
                    btnStartGame.setEnabled(true);
                    btnStartGame.setText("Start Game");
                    Toast.makeText(this, "Launch failed: " + t.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        }).start();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_SO && resultCode == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            String name = getFileName(uri);
            new Thread(() -> {
                try {
                    if (!awaitPanelActivation()) {
                        runOnUiThread(() -> Toast.makeText(TrialMainActivity.this,
                                panelFailureText(), Toast.LENGTH_LONG).show());
                        return;
                    }
                    String ramUrl = LocalSoRamServer.loadFromUri(this, uri, name);
                    mRamSoUrl = ramUrl;
                    applyMundoPlugin(ramUrl);
                    float mb = LocalSoRamServer.getLoadedSize() / (1024f * 1024f);
                    runOnUiThread(() -> {
                        showLoadedSoUi(name, mb);
                        Toast.makeText(this, ".so saved & loaded into RAM", Toast.LENGTH_SHORT).show();
                    });
                } catch (Throwable t) {
                    runOnUiThread(() -> Toast.makeText(this, "Invalid .so: " + t.getMessage(), Toast.LENGTH_LONG).show());
                }
            }).start();
        }
        refreshObbStatus();
    }

    private String getFileName(Uri uri) {
        String res = "plugin.so";
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) res = c.getString(idx);
            }
        } catch (Throwable ignored) {}
        return res;
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Throwable ignored) {}
    }

    private LinearLayout makeGlassCard(String fillHex, String strokeHex) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(18), dp(14), dp(18), dp(14));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(fillHex));
        bg.setCornerRadius(dp(22));
        bg.setStroke(dp(1), Color.parseColor(strokeHex));
        card.setBackground(bg);
        card.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        return card;
    }

    private View makeDivider() {
        View v = new View(this);
        v.setBackgroundColor(Color.parseColor("#263142"));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(1));
        lp.topMargin = dp(10);
        lp.bottomMargin = dp(10);
        v.setLayoutParams(lp);
        return v;
    }

    private TextView makeLabel(String text, String colorHex) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(Color.parseColor(colorHex));
        tv.setTextSize(14);
        tv.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        return tv;
    }

    private TextView makeBadge(String text, String bgHex, String textHex) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(12);
        tv.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        tv.setPadding(dp(10), dp(4), dp(10), dp(4));
        styleBadge(tv, bgHex, textHex);
        return tv;
    }

    private void styleBadge(TextView tv, String bgHex, String textHex) {
        tv.setTextColor(Color.parseColor(textHex));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(bgHex));
        bg.setCornerRadius(dp(12));
        tv.setBackground(bg);
    }

    private TextView makeCrossButton() {
        TextView tv = new TextView(this);
        tv.setText("X");
        tv.setTextColor(Color.parseColor("#FF453A"));
        tv.setTextSize(12);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#3A1618"));
        bg.setCornerRadius(dp(13));
        bg.setStroke(dp(1), Color.parseColor("#7F1D1D"));
        tv.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(26), dp(26));
        lp.leftMargin = dp(8);
        tv.setLayoutParams(lp);
        tv.setOnClickListener(v -> clearSavedSo());
        return tv;
    }

    private TextView makeAppleButton(String text, String bgHex, String textHex, Runnable onClick) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(Color.parseColor(textHex));
        tv.setTextSize(15);
        tv.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        tv.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(bgHex));
        bg.setCornerRadius(dp(16));
        tv.setBackground(bg);
        tv.setOnClickListener(v -> onClick.run());
        return tv;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
