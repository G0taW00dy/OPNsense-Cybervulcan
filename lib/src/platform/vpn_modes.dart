import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';

import '../core/config.dart';
import '../core/remote_modes.dart';
import '../net/router_link.dart' show LinkStatus;
import 'vpn_modes_windows.dart';

/// What the platform VPN is asked to carry.
class SystemVpnRequest {
  const SystemVpnRequest({
    required this.mode,
    required this.routes,
    required this.allowed,
    this.dns,
    this.mtu = 1280,
    this.transport = 'wireguard',
    this.config,
    this.split,
    this.direct = false,
    this.homeProbe,
  });

  /// From [AppConfig]: routes, allowed destinations and DNS for its mode.
  factory SystemVpnRequest.fromConfig(AppConfig cfg, {String transport = 'wireguard'}) => SystemVpnRequest(
        mode: cfg.mode,
        routes: systemVpnRoutes(cfg),
        allowed: systemVpnAllowed(cfg),
        dns: systemVpnDns(cfg),
        transport: transport,
        config: cfg,
        // v2.3 split DNS: Android only (the Windows adapter keeps its own DNS).
        split: Platform.isAndroid ? systemVpnSplit(cfg) : null,
        direct: Platform.isAndroid && systemVpnDirect(cfg),
        homeProbe: Platform.isAndroid ? _homeProbe(cfg) : null,
      );

  /// v2.3.7: the router's LAN address + web port; the Android VPN service
  /// itself tries it on every network change to switch home/away at once,
  /// even while the app is in the background.
  // v2.3.8: the router's own name from its address (e.g. router.example.com),
  // looked up on the phone's network like the app's own home check - the
  // LAN IP was often unknown (no probe at all) or not reachable from Wi-Fi.
  static String? _homeProbe(AppConfig cfg) {
    final u = Uri.tryParse(cfg.baseUrl.trim());
    if (u == null || u.host.isEmpty) return null;
    final port = u.hasPort ? u.port : (u.scheme == 'http' ? 80 : 443);
    return '${u.host}:$port';
  }

  /// v2.3.4 (Android, at home): the VPN stays up - so Always-on VPN and
  /// "Block connections without VPN" never cut the phone off - but carries
  /// nothing: every app goes straight out on the home Wi-Fi, DNS from the
  /// Wi-Fi (the router). Leaving home switches back to the chosen mode.
  factory SystemVpnRequest.atHome() => const SystemVpnRequest(
        mode: 'athome',
        routes: ['0.0.0.0/0', '::/0'],
        allowed: ['0.0.0.0/32'], // matches nothing: no destination uses the tunnel
        split: {'homeSuffixes': <String>[], 'homeDns': '', 'upstream': <String>[], 'upstreamVia': ''},
        direct: true,
      );

  /// The settings this request came from (Windows needs the endpoint and
  /// router address for its adapter routes). Not part of [toArgs].
  final AppConfig? config;

  final String mode;
  final List<String> routes;
  final List<String> allowed;
  final String? dns;
  final int mtu;

  /// Native dialer name (vpn_glue.go vpnDialers): `wireguard`, later `tailscale`.
  final String transport;

  /// v2.3 split DNS (remote_modes.dart systemVpnSplit), null = none.
  final Map<String, Object?>? split;

  /// v2.3.1: the internet part goes straight out (remote_modes.dart systemVpnDirect).
  final bool direct;

  /// v2.3.7: router address the Android service probes to detect home.
  final String? homeProbe;

  Map<String, Object?> toArgs() => {
        'mode': mode,
        'routes': routes,
        'allowed': allowed,
        'dns': dns ?? '',
        'mtu': mtu,
        'transport': transport,
        if (split != null) 'split': split,
        if (direct) 'direct': true,
        if (homeProbe != null) 'homeProbe': homeProbe,
      };

  /// Same request? (restart only when something changed)
  String get signature => jsonEncode(toArgs());
}

class SystemVpnStatus {
  const SystemVpnStatus({
    this.running = false,
    this.mode = '',
    this.transportUp = false,
    this.lastError,
    this.tcpActive = 0,
    this.udpActive = 0,
    this.rxBytes = 0,
    this.txBytes = 0,
  });

  final bool running;
  final String mode;

  /// The tunnel to the house is connected (traffic can flow).
  final bool transportUp;

  /// Plain-English reason the VPN stopped or could not start.
  final String? lastError;
  final int tcpActive;
  final int udpActive;
  final int rxBytes;
  final int txBytes;

  static const off = SystemVpnStatus();

  /// Parses the Android channel's map (native = Go status JSON).
  factory SystemVpnStatus.fromChannel(Map<Object?, Object?> m) {
    Map<String, dynamic> n = const {};
    final raw = m['native'];
    if (raw is String) {
      try {
        final j = jsonDecode(raw);
        if (j is Map<String, dynamic>) n = j;
      } on FormatException {
        // keep empty
      }
    }
    int i(String k) => n[k] is num ? (n[k] as num).toInt() : 0;
    final err = m['lastError'];
    return SystemVpnStatus(
      running: m['running'] == true,
      mode: m['mode'] is String ? m['mode'] as String : '',
      transportUp: n['transportUp'] == true,
      lastError: err is String && err.isNotEmpty ? err : null,
      tcpActive: i('tcpActive'),
      udpActive: i('udpActive'),
      rxBytes: i('rx'),
      txBytes: i('tx'),
    );
  }
}

class SystemVpnException implements Exception {
  SystemVpnException(this.message);

  /// Plain English, safe to show.
  final String message;
  @override
  String toString() => message;
}

/// The device's VPN slot, per platform. Android: [AndroidSystemVpn]
/// (VpnService). Windows implements the same interface (Wintun) and is
/// returned by [systemVpnForPlatform].
abstract class SystemVpn {
  /// False where the modes cannot work (then [unsupportedReason] says why).
  bool get isSupported;
  String? get unsupportedReason;

  /// Asks the user once for permission to run a VPN (Android consent
  /// screen). True when allowed. Call from a user action.
  Future<bool> prepare();

  /// Starts or reconfigures the VPN. Throws [SystemVpnException].
  Future<void> start(SystemVpnRequest request);
  Future<void> stop();
  Future<SystemVpnStatus> status();

  /// Whether some other VPN (e.g. the provider's app) is active right now.
  /// Our own VPN does not count. False where it cannot be told.
  Future<bool> otherVpnActive();
}

class UnsupportedSystemVpn implements SystemVpn {
  const UnsupportedSystemVpn([this.unsupportedReason = 'Not available on this device yet.']);
  @override
  final String? unsupportedReason;
  @override
  bool get isSupported => false;
  @override
  Future<bool> prepare() async => false;
  @override
  Future<void> start(SystemVpnRequest request) async => throw SystemVpnException(unsupportedReason!);
  @override
  Future<void> stop() async {}
  @override
  Future<SystemVpnStatus> status() async => SystemVpnStatus.off;
  @override
  Future<bool> otherVpnActive() async => false;
}

/// Android VpnService through MethodChannel `cybervulcan/vpn`
/// (android/.../VpnChannel.kt + CybervulcanVpnService.kt). The service talks
/// to the Go library directly (JNI), so the VPN outlives the Flutter engine.
/// v2.3.6: fires when Android says the phone changed network (Wi-Fi <->
/// mobile), so the app checks for the router straight away.
final StreamController<void> networkChanges = StreamController<void>.broadcast();
bool _networkHandlerSet = false;

class AndroidSystemVpn implements SystemVpn {
  AndroidSystemVpn([MethodChannel? channel]) : _ch = channel ?? const MethodChannel('cybervulcan/vpn') {
    if (!_networkHandlerSet) {
      _networkHandlerSet = true;
      _ch.setMethodCallHandler((call) async {
        if (call.method == 'networkChanged') networkChanges.add(null);
        return null;
      });
    }
  }
  final MethodChannel _ch;

  @override
  bool get isSupported => true;
  @override
  String? get unsupportedReason => null;

  @override
  Future<bool> prepare() async {
    try {
      return await _ch.invokeMethod<bool>('prepare') ?? false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  @override
  Future<void> start(SystemVpnRequest request) async {
    try {
      await _ch.invokeMethod<void>('start', request.toArgs());
    } on PlatformException catch (e) {
      throw SystemVpnException(e.message ?? 'The VPN could not start.');
    } on MissingPluginException {
      throw SystemVpnException('The VPN is not available in this build.');
    }
  }

  @override
  Future<void> stop() async {
    try {
      await _ch.invokeMethod<void>('stop');
    } on PlatformException {
      // Already stopped.
    } on MissingPluginException {
      // Nothing to stop.
    }
  }

  @override
  Future<SystemVpnStatus> status() async {
    try {
      final m = await _ch.invokeMethod<Map<Object?, Object?>>('status');
      return m == null ? SystemVpnStatus.off : SystemVpnStatus.fromChannel(m);
    } on PlatformException {
      return SystemVpnStatus.off;
    } on MissingPluginException {
      return SystemVpnStatus.off;
    }
  }

  @override
  Future<bool> otherVpnActive() async {
    try {
      return await _ch.invokeMethod<bool>('otherVpnActive') ?? false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  /// v2.1.22: whether the last [prepare] was refused without the consent
  /// screen showing - Android does that when another app (the VPN
  /// provider's) is set as the Always-on VPN.
  /// v2.3.5: (Always-on VPN, Block connections without VPN) for this app's
  /// running VPN, or (null, null) when unknown (not running / Android < 10).
  Future<(bool?, bool?)> alwaysOn() async {
    try {
      final m = await _ch.invokeMapMethod<String, Object?>('alwaysOn') ?? const {};
      return (m['alwaysOn'] as bool?, m['lockdown'] as bool?);
    } on Object {
      return (null, null);
    }
  }

  Future<bool> lastRefusalSilent() async {
    try {
      return await _ch.invokeMethod<bool>('lastRefusalSilent') ?? false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  /// Opens Android's VPN settings (Settings > Network > VPN).
  Future<bool> openVpnSettings() async {
    try {
      return await _ch.invokeMethod<bool>('openVpnSettings') ?? false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }
}

/// How long Windows keeps "Everything via home" (and its DNS lock) while the
/// tunnel can't reach home (v2.2.3).
const everythingHoldLimit = Duration(seconds: 90);

/// Whether a held Windows "Everything via home" session should pause now.
bool pauseEverythingNow(AppConfig cfg, {required bool windows, required DateTime holdingSince, required DateTime now}) =>
    windows && cfg.mode == 'everything' && now.difference(holdingSince) >= everythingHoldLimit;

/// Text when Android refused the VPN permission without asking (v2.1.22).
const silentVpnRefusalText = 'Android refused without asking: another VPN app (probably your VPN provider\'s) '
    'is set as the "Always-on VPN". Open VPN settings, tap the gear next to that app, turn off "Always-on VPN", '
    'then come back and tap the mode again.';

/// The platform's [SystemVpn]: Android VpnService, Windows Wintun adapter
/// (vpn_modes_windows.dart).
SystemVpn systemVpnForPlatform() => Platform.isAndroid
    ? AndroidSystemVpn()
    : Platform.isWindows
        ? WindowsSystemVpn.load()
        : const UnsupportedSystemVpn('"Home devices" and "Everything" are not available on this platform yet.');

/// What the Status page shows about the system VPN.
enum HomeLinkState { off, connecting, connected, waiting, error }

/// Keeps the system VPN in line with the settings and the router link, and
/// runs the phone's VPN-app reminder. Driven by the controller after every
/// router check ([onLink]).
class HomeLink {
  HomeLink(this.vpn, {DateTime Function()? clock}) : _clock = clock ?? DateTime.now;

  final SystemVpn vpn;
  final DateTime Function() _clock;

  /// v2.3 "Home + Proton": brings the Proton tunnel up before the VPN starts
  /// (returns a plain-English error, or null) and down when it stops. Set by
  /// the controller, which holds the Proton config.
  Future<String?> Function()? startProton;
  Future<void> Function()? stopProton;
  bool _protonUp = false;

  /// v2.3.5: drop the Proton tunnel so the next check brings it up again
  /// with the saved config (after the phone's server was changed).
  Future<void> restartProton() async {
    if (!_protonUp) return;
    await _protonOff();
    _runningSig = null;
  }

  Future<void> _protonOff() async {
    if (!_protonUp) return;
    _protonUp = false;
    try {
      await stopProton?.call();
    } on Object catch (_) {}
  }

  HomeLinkState state = HomeLinkState.off;
  String mode = '';

  /// Plain-English problem to show (null = none).
  String? error;

  String? _runningSig;
  bool _busy = false;
  ReminderState _reminder = const ReminderState();

  /// While a VPN mode is in use the remote tunnel must stay up in the
  /// background too (the VPN carries other apps' traffic through it).
  bool keepTunnelInBackground(AppConfig cfg) => vpn.isSupported && cfg.remoteEnabled && cfg.mode != 'app';

  /// After each router check: start / reconfigure / stop the VPN, and the
  /// reminder. [notify] shows a notification (title, body). Never throws.
  /// Returns true when the status line changed.
  Future<bool> onLink(AppConfig cfg, LinkStatus? link, {void Function(String title, String body)? notify}) async {
    if (_busy) return false;
    _busy = true;
    final before = describe();
    try {
      await _syncVpn(cfg, link);
      if (cfg.protonReminder && Platform.isAndroid && notify != null) {
        await _remind(cfg, link, notify);
      }
    } on Object catch (_) {
      // Must never break polling.
    } finally {
      _busy = false;
    }
    return describe() != before;
  }

  int _homeSeen = 0;
  bool _adopted = false;

  /// When a running VPN started being held on failed checks (v2.2.3).
  DateTime? _holdSince;

  Future<void> _syncVpn(AppConfig cfg, LinkStatus? link) async {
    if (!vpn.isSupported) {
      state = HomeLinkState.off;
      return;
    }
    // After an app restart the service may still be running (Always-on VPN
    // restarts it with the last settings): take it over so it can be stopped.
    if (!_adopted) {
      _adopted = true;
      try {
        if ((await vpn.status()).running) _runningSig = 'adopted';
      } on Object catch (_) {}
    }
    final home = link != null && link.connected && !link.remote;
    _homeSeen = home ? _homeSeen + 1 : 0;
    final action = systemVpnAction(cfg, link, homeSeen: _homeSeen);
    // v2.3.4: at home (confirmed) the Android VPN goes "carry nothing"
    // instead of off, so Always-on / Block connections keep working.
    if (action == VpnAction.stop &&
        home &&
        Platform.isAndroid &&
        cfg.remoteEnabled &&
        cfg.mode != 'app' &&
        remoteModeProblems(cfg).isEmpty) {
      _holdSince = null;
      // v2.3.7: the Proton tunnel stays up (idle) at home, so the Android
      // service can switch straight back to Home + Proton when leaving.
      // v2.3.13: send the CHOSEN mode, not the at-home one - the service
      // keeps it as its away settings and switches to "at home" by itself
      // (its own router check). Before, a mode changed at home never reached
      // the service until Settings > Save.
      if (remoteModeProblems(cfg).isEmpty && cfg.mode == 'dual' && !_protonUp) {
        final err = startProton == null ? null : await startProton!();
        _protonUp = err == null;
      }
      final req = SystemVpnRequest.fromConfig(cfg);
      if (req.signature != _runningSig) {
        try {
          await vpn.start(req);
          _runningSig = req.signature;
        } on SystemVpnException catch (e) {
          _runningSig = null;
          state = HomeLinkState.error;
          error = e.message;
          return;
        }
      }
      mode = 'athome';
      state = HomeLinkState.connected;
      error = null;
      return;
    }
    if (action == VpnAction.stop) {
      _holdSince = null;
      if (_runningSig != null || state != HomeLinkState.off) {
        await vpn.stop();
        _runningSig = null;
      }
      await _protonOff();
      state = HomeLinkState.off;
      mode = '';
      error = null;
      return;
    }
    if (action == VpnAction.hold) {
      // A failed or unclear check (or the first "home" sighting): never drop
      // a running VPN on that - its netstack holds traffic until the tunnel
      // is back. Not running = nothing to do yet.
      if (_runningSig == null) {
        if (state != HomeLinkState.error) state = HomeLinkState.off;
        return;
      }
      // v2.2.3, Windows "Everything via home": the DNS lock sends every lookup
      // into the tunnel, so a tunnel that stays away leaves the whole PC
      // without names (23 Nov). After [everythingHoldLimit] the mode pauses
      // (adapter and lock removed) and comes back by itself once the router
      // answers again.
      _holdSince ??= _clock();
      if (pauseEverythingNow(cfg, windows: Platform.isWindows, holdingSince: _holdSince!, now: _clock())) {
        await vpn.stop();
        _runningSig = null;
        _holdSince = null;
        state = HomeLinkState.error;
        error = 'Paused: home could not be reached for a while, so this PC\'s internet goes direct until it can be '
            '(it resumes by itself).';
        return;
      }
    } else {
      _holdSince = null;
      final problem = transportProblem(cfg, link!, windows: Platform.isWindows);
      if (problem != null) {
        if (_runningSig != null) {
          await vpn.stop();
          _runningSig = null;
        }
        state = HomeLinkState.error;
        error = problem;
        return;
      }
      // The system VPN rides on whichever engine connected the app: the
      // built-in Tailscale engine or the WireGuard tunnel.
      final req = SystemVpnRequest.fromConfig(cfg, transport: link.builtInTailscale ? 'tailscale' : 'wireguard');
      if (req.mode == 'dual' && !_protonUp) {
        final err = startProton == null ? 'The Proton tunnel is not available in this build.' : await startProton!();
        if (err != null) {
          state = HomeLinkState.error;
          error = err;
          return;
        }
        _protonUp = true;
      } else if (req.mode != 'dual') {
        await _protonOff();
      }
      if (req.signature != _runningSig) {
        state = HomeLinkState.connecting;
        try {
          await vpn.start(req);
          _runningSig = req.signature;
          mode = req.mode;
          error = null;
        } on SystemVpnException catch (e) {
          _runningSig = null;
          state = HomeLinkState.error;
          error = e.message;
          return;
        }
      }
    }
    final st = await vpn.status();
    if (st.running) {
      state = st.transportUp ? HomeLinkState.connected : HomeLinkState.waiting;
      error = null;
    } else if (_runningSig != null && st.lastError != null) {
      // Stopped underneath us (revoked by Android, another VPN app):
      // don't fight it on every poll - the user restarts it from Settings.
      state = HomeLinkState.error;
      error = st.lastError;
    } else {
      state = HomeLinkState.connecting; // service still starting
    }
  }

  /// Settings / Status: try again after an error (also re-asks permission).
  Future<void> retry(AppConfig cfg, LinkStatus? link) async {
    if (!await vpn.prepare()) {
      state = HomeLinkState.error;
      final v = vpn;
      error = v is AndroidSystemVpn && await v.lastRefusalSilent()
          ? silentVpnRefusalText
          : 'VPN permission was not given.';
      return;
    }
    _runningSig = null;
    error = null;
    state = HomeLinkState.off;
    await onLink(cfg, link);
  }

  /// Stops the VPN now (mode changed to app only, remote access off).
  Future<void> stop() async {
    await vpn.stop();
    await _protonOff();
    _runningSig = null;
    state = HomeLinkState.off;
    mode = '';
  }

  Future<void> _remind(AppConfig cfg, LinkStatus? link, void Function(String, String) notify) async {
    final place = placeFromLink(link);
    if (place == Place.unknown) return;
    // Only ask the platform when the place may be changing (cheap anyway).
    final other = await vpn.otherVpnActive();
    final (next, kind) = reminderStep(_reminder, now: place, otherVpnActive: other, at: _clock());
    _reminder = next;
    if (kind != null) {
      final (title, body) = reminderText(kind, cfg);
      notify(title, body);
    }
  }

  /// One line for the Status page, or null when no VPN mode is in use.
  String? describe() => switch (state) {
        HomeLinkState.off => null,
        HomeLinkState.connecting => 'Home link: ${homeLinkLabel(mode)} - connecting',
        HomeLinkState.connected => 'Home link: ${homeLinkLabel(mode)} - connected',
        HomeLinkState.waiting => 'Home link: ${homeLinkLabel(mode)} - waiting for remote access',
        HomeLinkState.error => 'Home link: ${error ?? 'stopped'}',
      };
}
