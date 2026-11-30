package com.opentether.app;

import android.app.Activity;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.PowerManager;
import android.provider.Settings;
import android.net.Uri;
import android.widget.TextView;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * FedNet Open Tether - Android phone side.
 *
 * Basic TCP-only SOCKS5 proxy on port 1080, exposed over ADB.
 * No VpnService, no UDP ASSOCIATE, IPv4 TCP only, by design.
 * The Windows desktop side forwards port 1080 over ADB.
 */
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView tv = new TextView(this);
        tv.setText("FedNet Open Tether\n"
                + "USB SOCKS5 proxy on port 1080, TCP only.\n"
                + "Status: foreground service running.\n"
                + "Connect the Windows Open Tether client over USB.\n"
                + "No VpnService, no UDP, IPv4 TCP only.");
        tv.setTextSize(18);
        tv.setPadding(40, 40, 40, 40);
        setContentView(tv);

        // Only start the service once per activity creation. Without this
        // guard, a rotation recreates the activity and re-fires the battery
        // exemption dialog and a second startForegroundService call.
        if (savedInstanceState != null) {
            return;
        }

        // Restart fix (2026-11-29, verified still in place): ask Android not
        // to kill the service for battery saving. START_STICKY alone is not
        // enough on most phones, the exemption is what keeps the service
        // alive after the app is swiped away.
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
                if (pm != null && !pm.isIgnoringBatteryOptimizations(getPackageName())) {
                    Intent batteryIntent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                    batteryIntent.setData(Uri.parse("package:" + getPackageName()));
                    startActivity(batteryIntent);
                }
            }
        } catch (Exception ignored) {
        }

        try {
            Intent intent = new Intent(this, TetherService.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent);
            } else {
                startService(intent);
            }
        } catch (Exception ignored) {
            // Starting a foreground service can throw if the app is in the
            // background on newer Android versions. Do not crash the activity.
        }
    }

    public static class TetherService extends Service {
        private static final int SOCKS_PORT = 1080;
        // Wake lock safety timeout: 12 hours. The lock is released in
        // onDestroy, this only stops a leaked lock draining the battery
        // forever if the service is killed without onDestroy running.
        private static final long WAKE_LOCK_TIMEOUT_MS = 12L * 60L * 60L * 1000L;

        private ServerSocket serverSocket;
        private final ExecutorService acceptPool = Executors.newSingleThreadExecutor();
        private final ExecutorService handshakePool = Executors.newFixedThreadPool(8);
        private final ExecutorService relayPool = Executors.newFixedThreadPool(64);
        private final Set<Socket> activeSockets = ConcurrentHashMap.newKeySet();
        private volatile boolean isRunning = true;
        private PowerManager.WakeLock wakeLock;

        private void readFully(InputStream in, byte[] buffer) throws IOException {
            int totalRead = 0;
            while (totalRead < buffer.length) {
                int read = in.read(buffer, totalRead, buffer.length - totalRead);
                if (read == -1) throw new EOFException("Unexpected end of stream");
                totalRead += read;
            }
        }

        private void sendSocksFailure(OutputStream out, int replyCode) throws IOException {
            out.write(new byte[]{
                0x05, (byte) replyCode, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x00,
                0x00, 0x00
            });
            out.flush();
        }

        @Override
        public void onCreate() {
            super.onCreate();
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "OpenTether::WakeLock");
                wakeLock.acquire(WAKE_LOCK_TIMEOUT_MS);
            }

            createNotificationChannel();
            Notification notification = buildNotification();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else {
                startForeground(1, notification);
            }

            startSocksServer();
        }

        private Notification buildNotification() {
            // Notification.Builder(Context, channelId) only exists on API 26+.
            // The old code used it unconditionally and would crash on older phones.
            Notification.Builder builder;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                builder = new Notification.Builder(this, "tether_channel");
            } else {
                builder = new Notification.Builder(this);
            }
            return builder
                    .setContentTitle("OpenTether Active")
                    .setContentText("USB SOCKS5 proxy running on port 1080, TCP only")
                    .setSmallIcon(android.R.drawable.ic_menu_share)
                    .setOngoing(true)
                    .build();
        }

        private void createNotificationChannel() {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                NotificationChannel channel = new NotificationChannel(
                        "tether_channel", "Tether Service", NotificationManager.IMPORTANCE_LOW);
                NotificationManager manager = getSystemService(NotificationManager.class);
                if (manager != null) manager.createNotificationChannel(channel);
            }
        }

        private void startSocksServer() {
            acceptPool.execute(() -> {
                try {
                    serverSocket = new ServerSocket(
                        SOCKS_PORT,
                        50,
                        InetAddress.getByName("127.0.0.1")
                    );
                    serverSocket.setSoTimeout(3000);
                    while (isRunning) {
                        try {
                            Socket clientSocket = serverSocket.accept();
                            if (!isRunning) {
                                closeQuietly(clientSocket);
                                break;
                            }
                            activeSockets.add(clientSocket);
                            handshakePool.execute(() -> handleSocksClient(clientSocket));
                        } catch (SocketTimeoutException e) {
                            // re-check loop
                        }
                    }
                } catch (BindException e) {
                    // Old code only printed the stack trace and left the
                    // service claiming to be Active with nothing listening
                    // on port 1080. A bind failure means the proxy is dead,
                    // so stop the service instead of lying about it.
                    e.printStackTrace();
                    stopSelf();
                } catch (IOException e) {
                    e.printStackTrace();
                    stopSelf();
                }
            });
        }

        private void handleSocksClient(Socket client) {
            Socket targetSocket = null;
            OutputStream out = null;
            boolean methodAccepted = false;
            boolean connectResponseSent = false;

            try {
                client.setSoTimeout(30_000);
                InputStream in = client.getInputStream();
                out = client.getOutputStream();

                // ---- SOCKS5 method negotiation ----
                int version = in.read();
                if (version != 5) { closeQuietly(client); return; }

                int numMethods = in.read();
                if (numMethods < 1) { closeQuietly(client); return; }

                byte[] methods = new byte[numMethods];
                readFully(in, methods);

                boolean supportsNoAuth = false;
                for (byte m : methods) {
                    if ((m & 0xFF) == 0x00) { supportsNoAuth = true; break; }
                }

                if (!supportsNoAuth) {
                    out.write(new byte[]{0x05, (byte) 0xFF});
                    out.flush();
                    closeQuietly(client);
                    return;
                }
                out.write(new byte[]{0x05, 0x00});
                out.flush();
                methodAccepted = true;

                // ---- SOCKS5 CONNECT request ----
                int ver = in.read();
                int cmd = in.read();
                int rsv = in.read();
                int atyp = in.read();

                if (ver < 0 || cmd < 0 || rsv < 0 || atyp < 0) {
                    closeQuietly(client);
                    return;
                }
                if (ver != 0x05 || rsv != 0x00) {
                    closeQuietly(client);
                    return;
                }
                if (cmd != 1) {
                    // CONNECT only. BIND (2) and UDP ASSOCIATE (3) are
                    // refused on purpose: this proxy is TCP only.
                    sendSocksFailure(out, 0x07);
                    closeQuietly(client);
                    return;
                }

                String targetHost;
                if (atyp == 1) {
                    byte[] ip = new byte[4];
                    readFully(in, ip);
                    targetHost = InetAddress.getByAddress(ip).getHostAddress();
                } else if (atyp == 3) {
                    int len = in.read();
                    if (len < 1) {
                        // Old code did new byte[len] with len == -1 on EOF,
                        // which threw NegativeArraySizeException, an unchecked
                        // exception that escaped this method and leaked the
                        // client socket. A zero-length domain is also invalid.
                        closeQuietly(client);
                        return;
                    }
                    byte[] domain = new byte[len];
                    readFully(in, domain);
                    targetHost = new String(domain, StandardCharsets.US_ASCII);
                } else {
                    // atyp 4 (IPv6) and anything else: not supported, IPv4 only.
                    sendSocksFailure(out, 0x08);
                    closeQuietly(client);
                    return;
                }

                byte[] portBytes = new byte[2];
                readFully(in, portBytes);
                int targetPort = ((portBytes[0] & 0xFF) << 8) | (portBytes[1] & 0xFF);

                // ---- Outbound connection ----
                targetSocket = new Socket();
                activeSockets.add(targetSocket);
                targetSocket.connect(new InetSocketAddress(targetHost, targetPort), 10_000);

                // ---- Success ----
                out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
                out.flush();
                connectResponseSent = true;

                // Clear timeouts for the long-lived relay
                client.setSoTimeout(0);
                targetSocket.setSoTimeout(0);

                Socket target = targetSocket;
                AtomicInteger directionsDone = new AtomicInteger(0);
                relayPool.execute(() -> relayStream(client, target, directionsDone));
                relayPool.execute(() -> relayStream(target, client, directionsDone));

            } catch (ConnectException e) {
                if (out != null && methodAccepted && !connectResponseSent) {
                    try { sendSocksFailure(out, 0x05); } catch (IOException ignored) {}
                }
                closeQuietly(client);
                closeQuietly(targetSocket);
            } catch (SocketTimeoutException e) {
                if (out != null && methodAccepted && !connectResponseSent) {
                    try { sendSocksFailure(out, 0x06); } catch (IOException ignored) {}
                }
                closeQuietly(client);
                closeQuietly(targetSocket);
            } catch (IOException e) {
                if (out != null && methodAccepted && !connectResponseSent) {
                    try { sendSocksFailure(out, 0x01); } catch (IOException ignored) {}
                }
                closeQuietly(client);
                closeQuietly(targetSocket);
            }
        }

        private void relayStream(Socket source, Socket destination, AtomicInteger directionsDone) {
            boolean cleanEof = false;
            try {
                InputStream in = source.getInputStream();
                OutputStream out = destination.getOutputStream();
                byte[] buffer = new byte[8192];
                int count;
                while ((count = in.read(buffer)) != -1) {
                    out.write(buffer, 0, count);
                    out.flush();
                }
                cleanEof = true;
            } catch (IOException ignored) {
            } finally {
                if (cleanEof) {
                    // Half-close: one direction finished cleanly, so shut
                    // down the destination's output and let the other
                    // direction finish. The old code closed both sockets
                    // the moment either direction ended, which broke
                    // connections that half-close (server sends FIN after
                    // its response while the client still has data to send).
                    try { destination.shutdownOutput(); } catch (IOException ignored) {}
                    try { source.shutdownInput(); } catch (IOException ignored) {}
                }
                if (directionsDone.incrementAndGet() >= 2 || !cleanEof) {
                    closeQuietly(source);
                    closeQuietly(destination);
                }
            }
        }

        private void closeQuietly(Socket socket) {
            if (socket != null) {
                activeSockets.remove(socket);
                try { socket.close(); } catch (IOException ignored) {}
            }
        }

        @Override
        public int onStartCommand(Intent intent, int flags, int startId) {
            // Restart fix (2026-11-29): if Android kills the service it
            // restarts it, onCreate re-binds port 1080 and re-acquires the
            // wake lock. Intent is null on a sticky restart, and nothing
            // here uses it, so that is safe.
            return START_STICKY;
        }

        @Override
        public IBinder onBind(Intent intent) { return null; }

        @Override
        public void onDestroy() {
            isRunning = false;
            try { if (serverSocket != null) serverSocket.close(); } catch (IOException ignored) {}
            // Close every live client/target socket so relay threads do not
            // linger after the service is destroyed. The old code only shut
            // down the pools, and socket reads are not interrupted by that.
            for (Socket s : activeSockets) {
                try { s.close(); } catch (IOException ignored) {}
            }
            activeSockets.clear();
            acceptPool.shutdownNow();
            handshakePool.shutdownNow();
            relayPool.shutdownNow();
            if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
            super.onDestroy();
        }
    }
}
