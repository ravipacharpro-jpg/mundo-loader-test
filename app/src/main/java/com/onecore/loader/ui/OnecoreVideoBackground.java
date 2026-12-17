package com.onecore.loader.ui;

import android.app.Activity;
import android.app.Application;
import android.content.res.AssetFileDescriptor;
import android.graphics.Color;
import android.media.AudioManager;
import android.media.MediaPlayer;
import android.os.Bundle;
import android.view.Surface;
import android.view.TextureView;
import android.view.ViewGroup;
import android.widget.FrameLayout;

import com.onecore.loader.R;

import java.util.Map;
import java.util.WeakHashMap;

/** Full-screen looping video background — ONECORE login screen only. */
public final class OnecoreVideoBackground {
    private static final Map<Activity, PlayerHolder> HOLDERS = new WeakHashMap<>();
    private static boolean sInstalled;
    private static boolean sMuted = false; // audio ON by default

    private OnecoreVideoBackground() {}

    private static final class PlayerHolder {
        TextureView textureView;
        MediaPlayer player;
        boolean prepared, releasing;
    }

    public static synchronized void install(Application app) {
        if (app == null || sInstalled) return;
        sInstalled = true;
        app.registerActivityLifecycleCallbacks(new Application.ActivityLifecycleCallbacks() {
            @Override public void onActivityCreated(Activity a, Bundle s) { if (isLogin(a)) attach(a); }
            @Override public void onActivityStarted(Activity a) {}
            @Override public void onActivityResumed(Activity a) {
                PlayerHolder h = HOLDERS.get(a);
                if (h != null && h.player != null && h.prepared) {
                    try { if (!h.player.isPlaying()) h.player.start(); } catch (Throwable ignored) {}
                }
            }
            @Override public void onActivityPaused(Activity a) {
                PlayerHolder h = HOLDERS.get(a);
                if (h != null && h.player != null) {
                    try { if (h.player.isPlaying()) h.player.pause(); } catch (Throwable ignored) {}
                }
            }
            @Override public void onActivityStopped(Activity a) {}
            @Override public void onActivitySaveInstanceState(Activity a, Bundle o) {}
            @Override public void onActivityDestroyed(Activity a) { release(a); }
        });
    }

    private static boolean isLogin(Activity a) {
        String n = a == null ? "" : a.getClass().getName();
        return n.endsWith(".LoginActivity") || n.endsWith(".ui.LoginActivity");
    }

    public static synchronized void attachTo(Activity activity) { attachInternal(activity); }

    private static synchronized void attach(Activity activity) { attachInternal(activity); }

    private static synchronized void attachInternal(Activity activity) {
        if (activity == null || HOLDERS.containsKey(activity)) return;
        try {
            ViewGroup decor = (ViewGroup) activity.getWindow().getDecorView();
            decor.setBackgroundColor(Color.TRANSPARENT);
            FrameLayout.LayoutParams fill = new FrameLayout.LayoutParams(
                    FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT);
            TextureView texture = new TextureView(activity);
            decor.addView(texture, 0, fill);
            MediaPlayer player = new MediaPlayer();
            player.setLooping(true);
            applyVolume(player);
            PlayerHolder holder = new PlayerHolder();
            holder.textureView = texture;
            holder.player = player;
            HOLDERS.put(activity, holder);
            texture.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
                @Override public void onSurfaceTextureAvailable(android.graphics.SurfaceTexture s, int w, int h) {
                    try { player.setSurface(new Surface(s)); prepare(activity, holder); } catch (Throwable ignored) {}
                }
                @Override public void onSurfaceTextureSizeChanged(android.graphics.SurfaceTexture s, int w, int h) {
                    try { player.setVideoScalingMode(MediaPlayer.VIDEO_SCALING_MODE_SCALE_TO_FIT_WITH_CROPPING); } catch (Throwable ignored) {}
                }
                @Override public boolean onSurfaceTextureDestroyed(android.graphics.SurfaceTexture s) {
                    try { player.setSurface(null); } catch (Throwable ignored) {}
                    return true;
                }
                @Override public void onSurfaceTextureUpdated(android.graphics.SurfaceTexture s) {}
            });
        } catch (Throwable ignored) {}
    }

    private static void prepare(Activity activity, PlayerHolder holder) {
        if (holder == null || holder.prepared || holder.releasing) return;
        holder.prepared = true;
        try {
            AssetFileDescriptor afd = activity.getResources().openRawResourceFd(R.raw.onecore_bg);
            if (afd == null) return;
            holder.player.setDataSource(afd.getFileDescriptor(), afd.getStartOffset(), afd.getLength());
            afd.close();
            holder.player.setOnPreparedListener(mp -> {
                try {
                    mp.setVideoScalingMode(MediaPlayer.VIDEO_SCALING_MODE_SCALE_TO_FIT_WITH_CROPPING);
                    mp.start();
                } catch (Throwable ignored) {}
            });
            holder.player.setOnErrorListener((mp, what, extra) -> true);
            holder.player.prepareAsync();
        } catch (Throwable ignored) {}
    }

    public static synchronized void releaseAll() {
        for (Activity a : new java.util.ArrayList<>(HOLDERS.keySet())) release(a);
    }

    private static synchronized void release(Activity activity) {
        PlayerHolder h = HOLDERS.remove(activity);
        if (h == null) return;
        h.releasing = true;
        try {
            if (h.player != null) {
                if (h.player.isPlaying()) h.player.stop();
                h.player.release();
            }
        } catch (Throwable ignored) {}
    }

    private static void applyVolume(MediaPlayer p) {
        if (p == null) return;
        try { float v = sMuted ? 0f : 1f; p.setVolume(v, v); } catch (Throwable ignored) {}
    }

    public static synchronized boolean isMuted() { return sMuted; }

    public static synchronized boolean toggleMute() { setMuted(!sMuted); return sMuted; }

    public static synchronized void setMuted(boolean muted) {
        sMuted = muted;
        for (PlayerHolder h : HOLDERS.values()) applyVolume(h.player);
    }
}
