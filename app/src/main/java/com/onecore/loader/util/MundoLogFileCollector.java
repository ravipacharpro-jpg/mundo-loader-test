package com.onecore.loader.util;

import android.content.Context;
import android.os.Build;
import android.os.Environment;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Generates persistent runtime, SDK, black-screen, and crash log files on disk
 * (app-external logs dir + /sdcard/Download/FeaturesticMundoLoader when writable).
 */
public final class MundoLogFileCollector {
    private static final long MAX_LOG_BYTES = 2L * 1024L * 1024L;
    private static final AtomicBoolean sStarted = new AtomicBoolean(false);
    private static final Object sLock = new Object();
    private static volatile File sPrimaryLogFile;
    private static volatile File sPublicLogFile;

    private MundoLogFileCollector() {}

    public static void init(Context ctx) {
        if (ctx == null) return;
        resolveFiles(ctx.getApplicationContext());
        if (!sStarted.compareAndSet(false, true)) return;

        logEvent(ctx, "SESSION",
                "Start model=" + Build.MODEL
                        + " android=" + Build.VERSION.RELEASE
                        + " sdk=" + Build.VERSION.SDK_INT
                        + " abi=" + (Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0 ? Build.SUPPORTED_ABIS[0] : "unknown"));

        Thread t = new Thread(MundoLogFileCollector::runLogcatPump, "Mundo-LogFilePump");
        t.setDaemon(true);
        t.start();
    }

    public static void logEvent(Context ctx, String tag, String message) {
        if (ctx != null && sPrimaryLogFile == null) {
            resolveFiles(ctx.getApplicationContext());
        }
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(new Date());
        appendLine(ts + " [" + tag + "] " + message);
    }

    public static void recordCrash(Context ctx, Thread thread, Throwable error) {
        if (ctx != null && sPrimaryLogFile == null) {
            resolveFiles(ctx.getApplicationContext());
        }
        String ts = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US).format(new Date());
        String threadName = thread != null ? thread.getName() : "unknown";
        String trace = android.util.Log.getStackTraceString(error);
        appendLine(ts + " [CRASH] thread=" + threadName + "\n" + trace);
    }

    public static String getLogPathSummary() {
        if (sPublicLogFile != null) return sPublicLogFile.getAbsolutePath();
        if (sPrimaryLogFile != null) return sPrimaryLogFile.getAbsolutePath();
        return "";
    }

    private static void resolveFiles(Context ctx) {
        try {
            File base = ctx.getExternalFilesDir("logs");
            if (base == null) base = new File(ctx.getFilesDir(), "logs");
            if (!base.exists()) base.mkdirs();
            sPrimaryLogFile = new File(base, "mundo-loader-latest.log");
        } catch (Throwable ignored) {}

        try {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R || Environment.isExternalStorageManager()) {
                File pubDir = new File(
                        Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                        "FeaturesticMundoLoader"
                );
                if (!pubDir.exists()) pubDir.mkdirs();
                if (pubDir.isDirectory() && pubDir.canWrite()) {
                    sPublicLogFile = new File(pubDir, "mundo-loader-latest.log");
                }
            }
        } catch (Throwable ignored) {}
    }

    private static void runLogcatPump() {
        Process proc = null;
        try {
            proc = new ProcessBuilder(
                    "logcat", "-v", "threadtime",
                    "-s",
                    "MundoEngine:*",
                    "MundoRuntime:*",
                    "MundoBinder:*",
                    "MundoLoader:*",
                    "FeaturesticAI:*",
                    "CoreGuard:*",
                    "UE4:*",
                    "*:E",
                    "DEBUG:F",
                    "libc:F"
            ).redirectErrorStream(true).start();

            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    appendLine(line);
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (proc != null) {
                try { proc.destroy(); } catch (Throwable ignored) {}
            }
        }
    }

    private static void appendLine(String line) {
        if (line == null) return;
        byte[] bytes = (line + "\n").getBytes(StandardCharsets.UTF_8);
        synchronized (sLock) {
            writeToFile(sPrimaryLogFile, bytes);
            writeToFile(sPublicLogFile, bytes);
        }
    }

    private static void writeToFile(File f, byte[] bytes) {
        if (f == null) return;
        try {
            if (f.exists() && f.length() > MAX_LOG_BYTES) {
                File prev = new File(f.getParentFile(), f.getName() + ".prev");
                if (prev.exists()) prev.delete();
                f.renameTo(prev);
            }
            try (FileOutputStream fos = new FileOutputStream(f, true)) {
                fos.write(bytes);
            }
        } catch (Throwable ignored) {}
    }
}
