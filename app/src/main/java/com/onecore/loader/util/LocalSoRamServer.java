package com.onecore.loader.util;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLEncoder;

/**
 * Persists a user-selected .so in app-private storage, keeps it in RAM,
 * and serves it over 127.0.0.1 loopback (supporting GET & HEAD) for MundoEngine.
 */
public final class LocalSoRamServer {

    private static final String PREFS = "trial_so_prefs";
    private static final String KEY_NAME = "so_name";
    private static final String FILE_NAME = "saved_trial_plugin.so";

    private static volatile byte[] sSoBytes = null;
    private static volatile String sSoName = "";
    private static volatile int sPort = -1;
    private static volatile ServerSocket sServer = null;

    private LocalSoRamServer() {}

    public static synchronized String loadFromUri(Context ctx, Uri uri, String displayName) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (InputStream is = ctx.getContentResolver().openInputStream(uri)) {
            if (is == null) throw new IllegalStateException("Cannot open selected .so file");
            byte[] buf = new byte[16384];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
        }
        byte[] data = bos.toByteArray();
        if (data.length < 16 || data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
            throw new IllegalArgumentException("Invalid ELF .so file");
        }
        File saved = new File(ctx.getFilesDir(), FILE_NAME);
        try (FileOutputStream fos = new FileOutputStream(saved)) {
            fos.write(data);
        }
        String cleanName = (displayName != null && !displayName.trim().isEmpty()) ? displayName.trim() : "plugin.so";
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_NAME, cleanName).apply();

        sSoBytes = data;
        sSoName = cleanName;
        ensureServerStarted();
        return pluginUrl();
    }

    /** Loads a bundled asset .so exactly like a user-picked file. */
    public static synchronized String loadFromAsset(Context ctx, String assetName) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (InputStream is = ctx.getAssets().open(assetName)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
        }
        byte[] data = bos.toByteArray();
        if (data.length < 16 || data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
            throw new IllegalArgumentException("Invalid ELF asset: " + assetName);
        }
        File saved = new File(ctx.getFilesDir(), FILE_NAME);
        try (FileOutputStream fos = new FileOutputStream(saved)) {
            fos.write(data);
        }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_NAME, assetName).apply();
        sSoBytes = data;
        sSoName = assetName;
        ensureServerStarted();
        return pluginUrl();
    }

    public static synchronized String restoreSaved(Context ctx) {
        try {
            File saved = new File(ctx.getFilesDir(), FILE_NAME);
            if (!saved.isFile() || saved.length() < 16) return "";
            byte[] data = new byte[(int) saved.length()];
            try (FileInputStream fis = new FileInputStream(saved)) {
                int off = 0;
                while (off < data.length) {
                    int r = fis.read(data, off, data.length - off);
                    if (r < 0) break;
                    off += r;
                }
            }
            if (data.length < 16 || data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') {
                return "";
            }
            SharedPreferences sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            sSoName = sp.getString(KEY_NAME, "plugin.so");
            sSoBytes = data;
            ensureServerStarted();
            return pluginUrl();
        } catch (Throwable ignored) {
            return "";
        }
    }

    public static synchronized void clearSaved(Context ctx) {
        sSoBytes = null;
        sSoName = "";
        try {
            File saved = new File(ctx.getFilesDir(), FILE_NAME);
            if (saved.exists()) saved.delete();
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply();
        } catch (Throwable ignored) {}
    }

    public static String getLoadedName() {
        return sSoName;
    }

    private static String pluginUrl() {
        String enc;
        try {
            enc = URLEncoder.encode(sSoName != null && !sSoName.isEmpty() ? sSoName : "plugin.so", "UTF-8");
        } catch (Throwable ignored) {
            enc = "plugin.so";
        }
        return "http://127.0.0.1:" + sPort + "/plugin.so?t=" + System.currentTimeMillis() + "&name=" + enc;
    }

    public static int getLoadedSize() {
        return sSoBytes != null ? sSoBytes.length : 0;
    }

    private static synchronized void ensureServerStarted() throws Exception {
        if (sServer != null && !sServer.isClosed() && sPort > 0) return;
        sServer = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
        sPort = sServer.getLocalPort();
        Thread t = new Thread(() -> {
            while (sServer != null && !sServer.isClosed()) {
                try {
                    Socket sock = sServer.accept();
                    new Thread(() -> handleClient(sock), "LocalSoClient").start();
                } catch (Throwable ignored) {}
            }
        }, "LocalSoRamServer");
        t.setDaemon(true);
        t.start();
    }

    private static void handleClient(Socket sock) {
        try (Socket s = sock) {
            BufferedReader br = new BufferedReader(new InputStreamReader(s.getInputStream()));
            String reqLine = br.readLine();
            String line;
            while ((line = br.readLine()) != null && !line.isEmpty()) {
                // drain request headers cleanly
            }
            boolean isHead = reqLine != null && reqLine.startsWith("HEAD ");
            byte[] data = sSoBytes;
            OutputStream os = s.getOutputStream();
            if (data == null) {
                os.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".getBytes());
                os.flush();
                return;
            }
            String hdr = "HTTP/1.1 200 OK\r\n"
                    + "Content-Type: application/octet-stream\r\n"
                    + "Content-Length: " + data.length + "\r\n"
                    + "Cache-Control: no-store\r\n"
                    + "Connection: close\r\n\r\n";
            os.write(hdr.getBytes());
            if (!isHead) {
                os.write(data);
            }
            os.flush();
        } catch (Throwable ignored) {}
    }
}
