package com.onecore.loader;

import android.content.Intent;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.onecore.loader.security.OnecoreSecurityGuard;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.UUID;

/**
 * Local random-key login for ONECORE Loader.
 *
 * No Key Panel / Box Panel request is made here. Any non-empty key is accepted
 * locally until a buyer connect panel is attached later. Runtime SDK key,
 * plugin URL and update metadata are delivered by Featurestic Shield.
 */
public class LoginActivity extends AppCompatActivity {
    private static final String PREF_NAME = "onecore_random_auth";
    private static final long SESSION_LENGTH_MS = 3650L * 24L * 60L * 60L * 1000L;

    private EditText etKey;
    private Button btnSignIn;
    private ProgressBar progress;
    private TextView tvStatus;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        setContentView(R.layout.activity_login);
        com.onecore.loader.ui.OnecoreVideoBackground.attachTo(this);
        OnecoreSecurityGuard.prefetchConfig();
        com.onecore.loader.update.AppUpdateManager.checkForUpdate(this);

        etKey = findViewById(R.id.etKey);
        btnSignIn = findViewById(R.id.btnSignIn);
        progress = findViewById(R.id.progressLogin);
        tvStatus = findViewById(R.id.tvLoginStatus);

        // Pre-fill the effective panel key so Sign In works without manual entry.
        etKey.setText(OnecoreSecurityGuard.resolveKey(this));

        btnSignIn.setOnClickListener(v -> attemptLogin());
    }

    private void attemptLogin() {
        final String key = etKey.getText() != null ? etKey.getText().toString().trim() : "";
        if (key.isEmpty()) {
            Toast.makeText(this, "Enter a random key", Toast.LENGTH_SHORT).show();
            return;
        }

        btnSignIn.setEnabled(false);
        progress.setVisibility(View.VISIBLE);
        tvStatus.setVisibility(View.VISIBLE);
        tvStatus.setTextColor(0xFF636366);
        tvStatus.setText("Activating Mundo engine...");

        long until = System.currentTimeMillis() + SESSION_LENGTH_MS;
        final String expiry = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date(until));
        saveSession(key, expiry, until);

        OnecoreSecurityGuard.activateSdkEngine(this, key, (activated, message) -> {
            if (!activated) {
                btnSignIn.setEnabled(true);
                progress.setVisibility(View.GONE);
                tvStatus.setTextColor(0xFFFF3B30);
                tvStatus.setText(message);
                Toast.makeText(LoginActivity.this, message, Toast.LENGTH_LONG).show();
                return;
            }
            String token = UUID.randomUUID().toString().replace("-", "").substring(0, 12).toUpperCase(Locale.US);
            Intent i = new Intent(LoginActivity.this, MainActivity.class);
            i.putExtra("license_key", key);
            i.putExtra("expiry", "Local Session • " + expiry);
            i.putExtra("modname", "ONECORE");
            i.putExtra("announcement", OnecoreSecurityGuard.getLiveAnnouncement());
            i.putExtra("session_token", token);
            startActivity(i);
            finish();
        });
    }

    private void saveSession(String key, String expiry, long until) {
        SharedPreferences sp = getSharedPreferences(PREF_NAME, MODE_PRIVATE);
        sp.edit()
                .putString("saved_key", key)
                .putString("saved_expiry", expiry)
                .putLong("saved_until", until)
                .apply();
    }

    @Override
    protected void onDestroy() {
        com.onecore.loader.ui.OnecoreVideoBackground.releaseAll();
        super.onDestroy();
    }
}
