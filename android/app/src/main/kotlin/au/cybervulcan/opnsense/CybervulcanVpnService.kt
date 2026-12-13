package au.cybervulcan.opnsense

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.system.OsConstants
import org.json.JSONArray
import org.json.JSONObject

/**
 * System VPN for the remote-access modes "Home devices only" and
 * "Everything via home".
 *
 * The interface's packets are handled in Go (package vpn): a netstack
 * terminates each flow and re-opens it through the app's WireGuard tunnel to
 * the router. That tunnel's own UDP socket lives in this app's process, so
 * the whole app is excluded from the VPN (addDisallowedApplication) -
 * otherwise the tunnel would route into itself. The app's own traffic never
 * needed the VPN: router API calls already go through the tunnel's loopback
 * forwarder, and the at-home check must see the real network.
 *
 * Lifecycle: started by the app (MethodChannel "cybervulcan/vpn") with the
 * routes; Go owns the interface fd. It keeps running without the Flutter
 * engine (foreground service, notification). Stop: the app, the notification
 * button, the system (onRevoke - another VPN app took the slot, or the user
 * disconnected in Settings) or Always-on VPN restarts (last settings reused;
 * traffic waits until the app has the tunnel up again).
 */
class CybervulcanVpnService : VpnService() {

    companion object {
        const val ACTION_START = "au.cybervulcan.opnsense.vpn.START"
        const val ACTION_STOP = "au.cybervulcan.opnsense.vpn.STOP"
        const val EXTRA_CONFIG = "config"

        private const val CHANNEL_ID = "home_link"
        private const val NOTIFICATION_ID = 7301
        private const val PREFS = "cybervulcan_vpn"
        private const val KEY_LAST_CONFIG = "last_config"
        // v2.3.7: the chosen (away) settings, kept while "athome" runs.
        private const val KEY_AWAY_CONFIG = "away_config"

        // Interface address. The netstack accepts any destination, so this
        // only has to be a private address unlikely to be a real LAN.
        private const val IFACE_ADDRESS = "10.233.233.1"

        // v2.3 split DNS: the VPN's DNS server. Go answers it in-process
        // (home names through the home tunnel, the rest elsewhere).
        private const val SPLIT_DNS_ADDRESS = "10.233.233.53"

        @Volatile
        var running = false
            private set

        @Volatile
        var mode = ""
            private set

        // v2.3.5: the running service, for its Always-on / lockdown state.
        @Volatile
        var instance: CybervulcanVpnService? = null
            private set

        /** {alwaysOn, lockdown} of the running VPN (Android 10+), or empty. */
        fun alwaysOnState(): Map<String, Boolean> {
            val s = instance ?: return emptyMap()
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return emptyMap()
            return mapOf("alwaysOn" to s.isAlwaysOn, "lockdown" to s.isLockdownEnabled)
        }

        @Volatile
        var lastError: String? = null
            private set

        fun start(context: Context, config: String) {
            lastError = null // a stale error must not look like this start failing
            context.startService(
                Intent(context, CybervulcanVpnService::class.java)
                    .setAction(ACTION_START)
                    .putExtra(EXTRA_CONFIG, config)
            )
        }

        fun stop(context: Context) {
            if (!running) return
            context.startService(Intent(context, CybervulcanVpnService::class.java).setAction(ACTION_STOP))
        }
    }

    private val handler = Handler(Looper.getMainLooper())

    // v2.3: re-open the tunnels' sockets when the phone changes network (tower,
    // Wi-Fi <-> mobile) and let split DNS follow the new network's DNS.
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    // v2.3.11: the home check is scheduled first and the native rebind runs
    // off the main thread, so a slow rebind can't hold the switch-over up.
    private val nativeExec = java.util.concurrent.Executors.newSingleThreadExecutor()
    private val networkChanged = Runnable {
        if (!running) return@Runnable
        lastProbe = "network changed ${java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())}, checking"
        notifyStatus(lastTransportUp ?: false)
        probeSoon()
        VpnChannel.notifyNetworkChanged()
        val dns = try { JSONArray(networkDns()) } catch (e: Throwable) { JSONArray() }
        nativeExec.execute {
            try {
                CvNative.networkChanged(JSONObject().put("dns", dns).toString())
            } catch (e: Throwable) {
                // Older library without the call: the Go watchdog still rebinds.
            }
        }
    }

    // v2.3.9: a fresh Wi-Fi often isn't ready 1.5 s after the change (no
    // route / DNS yet), so check again a few times over the next half minute.
    private fun probeSoon() {
        for (d in longArrayOf(500, 4_000, 10_000, 25_000)) {
            handler.postDelayed({ probeHome() }, d)
        }
    }

    @Volatile
    private var lastProbe = ""

    // v2.3.10: the phone's real network (Wi-Fi or mobile) from the default-
    // network callback; the home check runs on it explicitly, never through
    // this VPN (through the home tunnel the router always answers).
    @Volatile
    private var underlying: Network? = null

    // v2.3.7: home/away switch done here, so it happens within seconds of a
    // network change even with the app in the background. The service's own
    // sockets bypass its VPN, so on the home Wi-Fi the router answers directly.
    private val probeExec = java.util.concurrent.Executors.newSingleThreadExecutor()

    private fun probeHome() {
        val prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val away = prefs.getString(KEY_AWAY_CONFIG, null) ?: return
        val awayCfg = try { JSONObject(away) } catch (e: Exception) { return }
        val probe = awayCfg.optString("homeProbe", "")
        val awayMode = awayCfg.optString("mode", "home")
        if (probe.isEmpty() || awayMode == "app") {
            lastProbe = if (probe.isEmpty()) "home check off (no router name)" else ""
            return
        }
        val host = probe.substringBeforeLast(':')
        val port = probe.substringAfterLast(':').toIntOrNull() ?: 443
        probeExec.execute {
            val net = underlying
            val home = try {
                if (net == null) {
                    false
                } else {
                    val addr = net.getAllByName(host).firstOrNull { it is java.net.Inet4Address }
                        ?: net.getAllByName(host).first()
                    net.socketFactory.createSocket().use {
                        it.connect(java.net.InetSocketAddress(addr, port), 1_500)
                    }
                    true
                }
            } catch (e: Exception) {
                false
            }
            handler.post {
                if (!running) return@post
                lastProbe = "home check ${java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date())}: " +
                    (if (home) "router answered" else "no router")
                notifyStatus(lastTransportUp ?: false)
                val wantMode = if (home) "athome" else awayMode
                if (wantMode == mode) return@post
                val want = if (home) atHomeConfig(awayCfg) else away
                val err = startVpn(want)
                if (err != null) lastError = err
            }
        }
    }

    private fun atHomeConfig(awayCfg: JSONObject): String = JSONObject(awayCfg.toString())
        .put("mode", "athome")
        .put("routes", JSONArray(listOf("0.0.0.0/0", "::/0")))
        .put("allowed", JSONArray(listOf("0.0.0.0/32")))
        .put("direct", true)
        .put("dns", "")
        .put(
            "split",
            JSONObject().put("homeSuffixes", JSONArray()).put("homeDns", "")
                .put("upstream", JSONArray()).put("upstreamVia", ""),
        )
        .toString()

    /** DNS servers of the phone's own network (this app is outside the VPN). */
    private fun networkDns(): List<String> = try {
        val cm = getSystemService(ConnectivityManager::class.java)
        val lp = cm.getLinkProperties(cm.activeNetwork)
        lp?.dnsServers?.mapNotNull { it.hostAddress?.substringBefore('%') } ?: emptyList()
    } catch (e: Exception) {
        emptyList()
    }

    // v2.3.12: the default-network callback of a VPN app follows its own VPN
    // (which never changes), so it missed Wi-Fi <-> mobile. Watch the real
    // networks instead (NOT_VPN + INTERNET), and check every minute as well.
    private fun watchNetwork() {
        if (netCallback != null || Build.VERSION.SDK_INT < Build.VERSION_CODES.N) return
        val cm = getSystemService(ConnectivityManager::class.java)
        val cb = object : ConnectivityManager.NetworkCallback() {
            private fun later() {
                underlying = bestUnderlying()
                handler.removeCallbacks(networkChanged)
                handler.postDelayed(networkChanged, 1_500)
            }
            override fun onAvailable(network: Network) = later()
            override fun onLost(network: Network) = later()
            override fun onCapabilitiesChanged(network: Network, nc: android.net.NetworkCapabilities) {
                val before = underlying
                underlying = bestUnderlying()
                if (underlying != before) later()
            }
            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
                if (network == underlying) later()
            }
        }
        try {
            val req = android.net.NetworkRequest.Builder()
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            cm.registerNetworkCallback(req, cb)
            netCallback = cb
        } catch (e: Exception) {
            // Not fatal: the minute check below still switches.
        }
        underlying = bestUnderlying()
        handler.removeCallbacks(minuteCheck)
        handler.postDelayed(minuteCheck, 60_000)
    }

    private val minuteCheck: Runnable = object : Runnable {
        override fun run() {
            if (!running) return
            underlying = bestUnderlying()
            probeHome()
            handler.postDelayed(this, 60_000)
        }
    }

    /** The phone's real network: Wi-Fi first, else mobile (never this VPN). */
    private fun bestUnderlying(): Network? {
        val cm = getSystemService(ConnectivityManager::class.java)
        var cell: Network? = null
        for (n in cm.allNetworks) {
            val nc = cm.getNetworkCapabilities(n) ?: continue
            if (!nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            if (!nc.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            if (nc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) ||
                nc.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET)) return n
            if (cell == null) cell = n
        }
        return cell
    }

    private fun unwatchNetwork() {
        handler.removeCallbacks(networkChanged)
        handler.removeCallbacks(minuteCheck)
        netCallback?.let {
            try {
                getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(it)
            } catch (e: Exception) {
            }
        }
        netCallback = null
    }
    private var lastTransportUp: Boolean? = null
    private val refresh = object : Runnable {
        override fun run() {
            if (!running) return
            val up = try {
                JSONObject(CvNative.vpnStatus()).optBoolean("transportUp", false)
            } catch (e: Throwable) {
                false
            }
            if (up != lastTransportUp) {
                lastTransportUp = up
                notifyStatus(up)
            }
            handler.postDelayed(this, 15_000)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        // ACTION_START from the app, or SERVICE_INTERFACE / null from
        // Always-on VPN: reuse the last settings.
        val prefs = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val config = intent?.getStringExtra(EXTRA_CONFIG)
            ?: prefs.getString(KEY_LAST_CONFIG, null)
        if (config == null) {
            lastError = "Open Cybervulcan and choose what remote access carries first."
            stopSelf()
            return START_NOT_STICKY
        }
        // v2.3.7: remember the chosen settings; "athome" is only a state, so an
        // Always-on restart away from home never comes back carrying nothing.
        val isAtHome = try { JSONObject(config).optString("mode") == "athome" } catch (e: Exception) { false }
        if (!isAtHome) prefs.edit().putString(KEY_LAST_CONFIG, config).putString(KEY_AWAY_CONFIG, config).apply()
        val err = startVpn(config)
        if (err != null) {
            lastError = err
            stopVpn()
            stopSelf()
        } else {
            probeSoon()
        }
        return START_NOT_STICKY
    }

    /** Returns a plain-English error, or null when the VPN is up. */
    private fun startVpn(config: String): String? {
        CvNative.loadError?.let { return "The remote-access library is missing from this build ($it)." }
        val cfg = try {
            JSONObject(config)
        } catch (e: Exception) {
            return "Bad VPN settings."
        }
        val newMode = cfg.optString("mode", "home")
        val mtu = cfg.optInt("mtu", 1280)
        val routes = cfg.optJSONArray("routes") ?: JSONArray()
        val dns = cfg.optString("dns", "")
        val split = cfg.optJSONObject("split")
        // v2.3.1: "home" carrying all traffic, internet straight out (Go side).
        val direct = cfg.optBoolean("direct", false)

        if (running) {
            CvNative.vpnStop() // closes the old interface
            running = false
        }
        val builder = Builder()
            .setSession(
                when (newMode) {
                    "everything" -> "Cybervulcan - everything via home"
                    "dual" -> "Cybervulcan - home + Proton"
                    "athome" -> "Cybervulcan - at home (all direct)"
                    else -> "Cybervulcan - home devices"
                }
            )
            .setMtu(mtu)
            .addAddress(IFACE_ADDRESS, 32)
            .setBlocking(true)
            .setConfigureIntent(openAppIntent())
        try {
            builder.addDisallowedApplication(packageName)
            var anyV4 = false
            for (i in 0 until routes.length()) {
                val parts = routes.getString(i).split("/")
                val addr = parts[0]
                val prefix = parts.getOrNull(1)?.toInt() ?: (if (addr.contains(':')) 128 else 32)
                builder.addRoute(addr, prefix)
                if (!addr.contains(':')) anyV4 = true
            }
            if (!anyV4) return "No home devices to route."
            if (split != null) {
                // v2.3: every lookup goes to the in-app DNS splitter.
                if (newMode != "everything" && newMode != "dual") builder.addRoute(SPLIT_DNS_ADDRESS, 32)
                builder.addDnsServer(SPLIT_DNS_ADDRESS)
            } else if (dns.isNotEmpty()) builder.addDnsServer(dns)
        } catch (e: Exception) {
            return "Invalid route or DNS server: ${e.message}"
        }
        if (newMode == "home" && !direct) {
            // Split tunnel: IPv6 keeps using the normal network. (With no
            // IPv6 route Android would otherwise block IPv6 for all apps.)
            builder.allowFamily(OsConstants.AF_INET6)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false) // metered only if the real network is
        }
        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            null
        } ?: return "Android did not allow the VPN (permission not granted or revoked)."

        // Go owns the fd from here on and closes it on stop.
        val goCfg = JSONObject()
            .put("mode", newMode)
            .put("mtu", mtu)
            .put("transport", cfg.optString("transport", "wireguard"))
            .put("allowed", cfg.optJSONArray("allowed") ?: JSONArray())
            .put("direct", direct)
        if (split != null) {
            // The phone's own DNS is the upstream for other names unless the
            // app gave one (Proton's DNS in "Home + Proton").
            val ups = split.optJSONArray("upstream")
            if (ups == null || ups.length() == 0) split.put("upstream", JSONArray(networkDns()))
            goCfg.put("split", split)
        } else if (dns.isNotEmpty()) goCfg.put("dns", dns)
        val reply = try {
            JSONObject(CvNative.vpnStart(pfd.detachFd(), goCfg.toString()))
        } catch (e: Throwable) {
            return "The VPN could not start: ${e.message}"
        }
        if (reply.has("error")) return "The VPN could not start: ${reply.getString("error")}"

        running = true
        mode = newMode
        lastError = null
        lastTransportUp = null
        goForeground()
        watchNetwork()
        handler.removeCallbacks(refresh)
        handler.post(refresh)
        return null
    }

    private fun stopVpn() {
        handler.removeCallbacks(refresh)
        unwatchNetwork()
        if (CvNative.loadError == null) {
            try {
                CvNative.vpnStop()
            } catch (e: Throwable) {
                // Library state is gone anyway.
            }
        }
        running = false
        mode = ""
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    override fun onRevoke() {
        lastError = "The VPN was turned off by Android (another VPN app started, or it was disconnected in Settings)."
        stopVpn()
        stopSelf()
        super.onRevoke()
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        if (running) stopVpn()
        super.onDestroy()
    }

    // ------------------------------------------------------------ notification

    private fun modeLabel() = when (mode) {
        "everything" -> "Everything"
        "dual" -> "Home + Proton"
        else -> "Home devices only"
    }

    private fun openAppIntent(): PendingIntent = PendingIntent.getActivity(
        this, 0,
        Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
    )

    private fun buildNotification(transportUp: Boolean): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Home link (VPN)", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "Shown while the phone uses the VPN to reach home"
                    setShowBadge(false)
                }
            )
        }
        val stop = PendingIntent.getService(
            this, 1,
            Intent(this, CybervulcanVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(R.drawable.ic_stat_opn)
            .setContentTitle(
                if (mode == "athome") "At home - all direct"
                else if (transportUp) "Connected to home - ${modeLabel()}"
                else "Home link waiting - ${modeLabel()}"
            )
            .setContentText(
                (if (mode == "athome" || transportUp) "Tap to open Cybervulcan"
                else "Remote access is not connected - open Cybervulcan") +
                    (if (lastProbe.isNotEmpty()) " · $lastProbe" else "")
            )
            .setContentIntent(openAppIntent())
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Disconnect", stop).build())
            .build()
    }

    private fun goForeground() {
        val n = buildNotification(transportUp = true)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                // VPN apps may use systemExempted (the VPN is established by now).
                startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } else {
                startForeground(NOTIFICATION_ID, n)
            }
        } catch (e: Exception) {
            // Not fatal: Android keeps a bound VpnService alive anyway; we
            // just lose the persistent notification.
        }
    }

    private fun notifyStatus(transportUp: Boolean) {
        try {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification(transportUp))
        } catch (e: Exception) {
            // Notifications disabled: nothing to update.
        }
    }
}
