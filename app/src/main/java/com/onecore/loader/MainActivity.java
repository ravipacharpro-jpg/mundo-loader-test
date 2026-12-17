package com.onecore.loader;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.widget.Button;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.featurestic.mundo.core.MundoNative;
import com.featurestic.mundo.core.MundoStreamproofGuard;
import com.onecore.loader.security.OnecoreSecurityGuard;

import net_62v.external.MetaActivationManager;
import net_62v.external.MetaActivityManager;
import net_62v.external.MetaApplicationInstaller;
import net_62v.external.MetaPackageManager;

public class MainActivity extends AppCompatActivity {
    private static final String TARGET_PKG = "com.pubg.imobile";
    private static final int REQ_OBB_PICKER = 2201;

    private String selectedPkg = TARGET_PKG;
    private android.widget.Button btnLaunch;
    private TextView tvHeader, tvExpiry, tvEngineStatus, tvGameState, tvSdkPill, tvAnnouncement;
    private android.view.View layoutAnnouncement;
    private Switch switchHideEsp;
    private volatile boolean isLaunching = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        com.onecore.loader.ui.OnecoreVideoBackground.releaseAll();
        setContentView(R.layout.activity_main);

        tvHeader = findViewById(R.id.tvBrandHeader);
        tvExpiry = findViewById(R.id.tvExpiryValue);
        tvEngineStatus = findViewById(R.id.tvEngineStatus);
        tvGameState = findViewById(R.id.tvGameState);
        tvSdkPill = findViewById(R.id.tvSdkPill);
        tvAnnouncement = findViewById(R.id.tvAnnouncement);
        layoutAnnouncement = findViewById(R.id.layoutAnnouncement);
        switchHideEsp = findViewById(R.id.switchHideEsp);

        selectedPkg = TARGET_PKG;

        String modname = getIntent().getStringExtra("modname");
        String expiry = getIntent().getStringExtra("expiry");
        String announcement = getIntent().getStringExtra("announcement");
        if (announcement == null || announcement.trim().isEmpty()) {
            announcement = OnecoreSecurityGuard.getLiveAnnouncement();
        }
        if (modname != null && !modname.isEmpty()) tvHeader.setText(modname);
        if (expiry != null && !expiry.isEmpty()) tvExpiry.setText("Expires: " + expiry);
        if (announcement != null && !announcement.trim().isEmpty()) {
            tvAnnouncement.setText(announcement.trim());
            layoutAnnouncement.setVisibility(android.view.View.VISIBLE);
        }

        refreshStatus();
        ensureStoragePermission();
        com.onecore.loader.update.AppUpdateManager.checkForUpdate(this);

        switchHideEsp.setOnCheckedChangeListener((btn, isChecked) -> {
            MundoStreamproofGuard.setEnabled(isChecked, MainActivity.this);
            Toast.makeText(MainActivity.this,
                    isChecked ? "Hide ESP Enabled" : "Hide ESP Disabled", Toast.LENGTH_SHORT).show();
        });

        Button btnClone = findViewById(R.id.btnCloneGame);
        btnClone.setOnClickListener(v -> {
            int res = MetaApplicationInstaller.cloneApp(selectedPkg, "0");
            Toast.makeText(this,
                    res == 0 ? "Linked " + selectedPkg + " (Zero-Copy)" : "Install " + selectedPkg + " on phone first",
                    Toast.LENGTH_SHORT).show();
            refreshStatus();
            ensureStoragePermission();
        });

        btnLaunch = findViewById(R.id.btnLaunchGame);
        btnLaunch.setOnClickListener(v -> handleLaunchGame());

        Button btnClean = findViewById(R.id.btnCleanData);
        btnClean.setOnClickListener(v -> {
            MetaPackageManager.cleanPackageDataAsUser(selectedPkg, "0");
            Toast.makeText(this, "Virtual sandbox data cleaned for " + selectedPkg, Toast.LENGTH_SHORT).show();
        });

        Button btnLogout = findViewById(R.id.btnSignOut);
        btnLogout.setOnClickListener(v -> {
            startActivity(new Intent(this, LoginActivity.class));
            finish();
        });
    }

    private void handleLaunchGame() {
        if (isLaunching) return;
        com.onecore.loader.util.MundoLogFileCollector.init(this);
        com.onecore.loader.util.MundoLogFileCollector.logEvent(this, "LAUNCH", "handleLaunchGame pkg=" + selectedPkg);

        if (!com.onecore.loader.util.ObbSetup.hasAllFilesPermission(this)) {
            Toast.makeText(this, "Please grant All Files Access for OBB synchronization", Toast.LENGTH_LONG).show();
            ensureStoragePermission();
            return;
        }

        if (!MetaPackageManager.isInnerAppInstalled(selectedPkg)) {
            int res = MetaApplicationInstaller.cloneApp(selectedPkg, "0");
            if (res != 0) {
                Toast.makeText(this, selectedPkg + " not found on device", Toast.LENGTH_LONG).show();
                return;
            }
        }

        // Fast path: if this loader's host OBB is ready OR original OBB is directly readable, launch immediately
        boolean hostObbReady = com.onecore.loader.util.ObbSetup.isReady(this);
        String obbDiag = hostObbReady ? "Host OBB Ready" : com.onecore.loader.util.ObbSetup.diagnoseOriginal();
        if (hostObbReady || !obbDiag.startsWith("NO:")) {
            launchGameNow();
            return;
        }

        // OBB not present yet -> RDX-style copy with live percentage in Launch Game button, then auto-launch
        isLaunching = true;
        btnLaunch.setEnabled(false);
        btnLaunch.setText("Syncing OBB (0%)");
        tvGameState.setText("Syncing OBB (0%)...");

        new Thread(() -> {
            boolean ok = com.onecore.loader.util.ObbSetup.tryAutoCopy(this, (percent, msg) ->
                    runOnUiThread(() -> {
                        if (isLaunching) {
                            btnLaunch.setText("Syncing OBB (" + percent + "%)");
                            tvGameState.setText(msg != null ? msg : ("Syncing OBB (" + percent + "%)..."));
                        }
                    }));
            runOnUiThread(() -> {
                isLaunching = false;
                btnLaunch.setEnabled(true);
                btnLaunch.setText("Launch Game");
                refreshStatus();
                if (ok && com.onecore.loader.util.ObbSetup.isReady(this)) {
                    launchGameNow();
                } else {
                    requestSafObbPicker();
                }
            });
        }, "ONECORE-OBB").start();
    }

    private void launchGameNow() {
        if (MetaActivationManager.getActivationStatus()) {
            proceedLaunchInsideMundo();
            return;
        }

        String savedKey = getSharedPreferences("onecore_random_auth", MODE_PRIVATE)
                .getString("saved_key", "");
        if (savedKey == null || savedKey.isEmpty()) {
            savedKey = getIntent().getStringExtra("license_key");
        }
        if (savedKey == null || savedKey.isEmpty()) savedKey = OnecoreSecurityGuard.resolveKey(this);

        btnLaunch.setText("Syncing Engine...");
        btnLaunch.setEnabled(false);
        tvGameState.setText("Syncing SDK Engine...");
        OnecoreSecurityGuard.activateSdkEngine(this, savedKey, (ok, msg) -> runOnUiThread(() -> {
            if (!ok) {
                btnLaunch.setText("Launch Game");
                btnLaunch.setEnabled(true);
                tvGameState.setText("SDK Sync Failed: " + msg);
                Toast.makeText(MainActivity.this, "SDK Error: " + msg, Toast.LENGTH_LONG).show();
                return;
            }
            proceedLaunchInsideMundo();
        }));
    }

    private void proceedLaunchInsideMundo() {
        btnLaunch.setText("Launching Game...");
        btnLaunch.setEnabled(false);
        tvGameState.setText("Target: " + selectedPkg + " (Launching...)");
        MetaActivityManager.launchApp(selectedPkg);
        btnLaunch.postDelayed(() -> {
            btnLaunch.setText("Launch Game");
            btnLaunch.setEnabled(true);
            refreshStatus();
        }, 1800);
    }

    private void requestSafObbPicker() {
        Toast.makeText(this, "Select 'Use this folder' to grant OBB access for " + selectedPkg, Toast.LENGTH_LONG).show();
        try {
            startActivityForResult(com.onecore.loader.util.ObbSetup.treePickerIntent(), REQ_OBB_PICKER);
        } catch (Throwable t) {
            try {
                Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                pick.addCategory(Intent.CATEGORY_OPENABLE);
                pick.setType("*/*");
                startActivityForResult(pick, REQ_OBB_PICKER);
            } catch (Throwable t2) {
                Toast.makeText(this, "File picker unavailable", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void refreshStatus() {
        String ver = MundoNative.isLoaded() ? MundoNative.nativeGetEngineVersion() : "Java-Fallback";
        boolean sdkOk = MetaActivationManager.getActivationStatus();
        tvEngineStatus.setText("Engine: " + ver + " | SDK: " + (sdkOk ? "Active" : MetaActivationManager.getActivationMessage()));
        if (tvSdkPill != null) {
            tvSdkPill.setText(sdkOk ? "Active" : "Offline");
        }

        boolean installed = MetaPackageManager.isInnerAppInstalled(selectedPkg);
        boolean obbReady = com.onecore.loader.util.ObbSetup.isReady(this)
                || !com.onecore.loader.util.ObbSetup.diagnoseOriginal().startsWith("NO:");
        String stateText;
        if (!installed) {
            stateText = "Not Linked";
        } else if (obbReady) {
            stateText = "Ready (OBB Synced)";
        } else {
            stateText = "Ready (OBB Auto-Sync on Launch)";
        }
        tvGameState.setText("Target: " + selectedPkg + " • " + stateText);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, android.content.Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_OBB_PICKER || resultCode != RESULT_OK || data == null || data.getData() == null) return;
        final android.net.Uri uri = data.getData();
        try {
            getContentResolver().takePersistableUriPermission(uri,
                    android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (Throwable ignored) {}

        isLaunching = true;
        btnLaunch.setEnabled(false);
        btnLaunch.setText("Syncing OBB (0%)");
        tvGameState.setText("Syncing OBB (0%)...");

        new Thread(() -> {
            com.onecore.loader.util.ObbSetup.Progress progressCb = (percent, msg) ->
                    runOnUiThread(() -> {
                        if (isLaunching) {
                            btnLaunch.setText("Syncing OBB (" + percent + "%)");
                            tvGameState.setText(msg != null ? msg : ("Syncing OBB (" + percent + "%)..."));
                        }
                    });
            boolean ok = com.onecore.loader.util.ObbSetup.copyFromTreeUri(this, uri, progressCb);
            if (!ok) {
                ok = com.onecore.loader.util.ObbSetup.copyFromUri(this, uri, progressCb);
            }
            final boolean okFinal = ok && com.onecore.loader.util.ObbSetup.isReady(this);
            runOnUiThread(() -> {
                isLaunching = false;
                btnLaunch.setEnabled(true);
                btnLaunch.setText("Launch Game");
                refreshStatus();
                if (okFinal) {
                    launchGameNow();
                } else {
                    tvGameState.setText("OBB copy failed - select Android/obb/" + selectedPkg + " or .obb file");
                    Toast.makeText(this, "OBB copy failed - please select the BGMI OBB folder or file", Toast.LENGTH_LONG).show();
                }
            });
        }, "ONECORE-OBB").start();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!isLaunching) {
            refreshStatus();
        }
    }

    private void ensureStoragePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (!Environment.isExternalStorageManager()) {
                Toast.makeText(this, "Grant All Files Access for OBB support", Toast.LENGTH_LONG).show();
                try {
                    Intent intent = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION);
                    intent.setData(Uri.parse("package:" + getPackageName()));
                    startActivity(intent);
                } catch (Throwable t) {
                    try {
                        startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
                    } catch (Throwable ignored) {}
                }
            }
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            if (checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{
                        Manifest.permission.READ_EXTERNAL_STORAGE,
                        Manifest.permission.WRITE_EXTERNAL_STORAGE
                }, 1001);
            }
        }
    }
}
