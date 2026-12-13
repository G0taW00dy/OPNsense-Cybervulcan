import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import '../core/config.dart';
import '../core/controller.dart';
import '../core/network_map.dart';
import '../core/pc_mode.dart';
import '../core/quick_tests.dart';
import '../core/router_server_list.dart';
import '../core/remote_modes.dart' show protonDnsServer, systemVpnDns;
import '../core/security_tests.dart';
import '../net/native_http.dart';
import '../platform/vpn_modes.dart';
import 'theme.dart';

/// v2.0 security Tests page: score, grouped checks (router side + outside),
/// run one or all, history and a copyable report.
class TestsPage extends StatefulWidget {
  const TestsPage({super.key, required this.controller});
  final CybervulcanController controller;

  @override
  State<TestsPage> createState() => _TestsPageState();
}

/// v2.3.5: checks added by the run itself in Home + Proton / Everything
/// (see _tunnelChecks); their "run again" re-runs everything.
Future<SecurityTestResult> _rerunAll(TestEnv env) async => throw StateError('run all');

const _extraTests = [
  SecurityTest('tunnel_vs_phone', 'Tunnel vs phone network', TestGroup.leaks, _rerunAll, external: true),
  SecurityTest('always_on', 'Phone kill switch', TestGroup.leaks, _rerunAll),
];

class _TestsPageState extends State<TestsPage> {
  final _http = http.Client();
  final Map<String, SecurityTestResult> _results = {};
  final Set<String> _running = {};
  List<TestRun> _history = [];
  DateTime? _lastRun;
  String? _deviceIp;
  ExpectedPath _expected = ExpectedPath.unknown;

  CybervulcanController get c => widget.controller;

  @override
  void initState() {
    super.initState();
    _history = decodeHistory(c.prefs.getString(testHistoryKey));
    if (_history.isNotEmpty) {
      final last = _history.first;
      _lastRun = last.at;
      for (final r in last.results) {
        _results[r.id] = r;
      }
    }
    unawaited(_detectDevice());
  }

  bool _detected = false;

  /// Away (not on a house network) with Windows "Everything via home" up.
  bool _viaHome(String? _) => everythingViaHomeActive(
        cfg: c.config,
        windows: Platform.isWindows,
        homeLinkConnected: c.homeLink.state == HomeLinkState.connected,
        atHome: c.atHome,
      );

  /// Fill the device / expected-path chips on open, not only after a run
  /// (22 Nov: the PC showed "not on a house network" until Run all).
  Future<void> _detectDevice() async {
    try {
      final ip = c.snapshot.pcIp ?? await detectPcIp(c.config);
      if (!mounted) return;
      setState(() {
        _deviceIp = ip;
        _expected = expectedPathFor(
          deviceIp: ip,
          cfg: c.config,
          bypassActive: c.snapshot.bypassActive,
          pcClear: c.supportsPcMode ? c.snapshot.pcClear : null,
          everythingViaHome: _viaHome(ip),
        );
      });
    } on Object {
      // Chips stay as they are.
    } finally {
      if (mounted) setState(() => _detected = true);
    }
  }

  @override
  void dispose() {
    _http.close();
    super.dispose();
  }

  Future<TestEnv> _env() async {
    _deviceIp = c.snapshot.pcIp ?? await detectPcIp(c.config);
    _expected = expectedPathFor(
      deviceIp: _deviceIp,
      cfg: c.config,
      bypassActive: c.snapshot.bypassActive,
      pcClear: c.supportsPcMode ? c.snapshot.pcClear : null,
      everythingViaHome: _viaHome(_deviceIp),
    );
    // Countries of the servers the tunnels use now (JP#153 -> JP).
    final names = <String>[];
    try {
      final (m, b) = await c.tunnelPeers();
      final list = c.cachedServers();
      for (final p in [m, b]) {
        final s = p.match(list) ??
            serverFromTunnelPeer(name: p.name, address: p.address, publicKey: p.publicKey, port: p.port);
        if (s != null) {
          names.add(s.name);
        } else if (c.config.externalTests && p.address.isNotEmpty) {
          // Server not in this device's list (e.g. server switcher off on the
          // PC): look up the tunnel endpoint's country instead, so a Tokyo
          // tunnel is not judged against the default "VPN country" (22 Nov).
          try {
            final g = await QuickTests(_http).geo(p.address);
            final cc = g.countryCode?.toUpperCase();
            if (cc != null && cc.length == 2) names.add('$cc#endpoint');
          } on Object {
            // Ignore: the setting is used alone.
          }
        }
      }
    } on Object {
      // Without peers the "VPN country" setting is used alone.
    }
    // v2.2.1: a read-only API user (family app) can't read the tunnel setup,
    // only the live status - the tunnel peer names there (CVT_SG.82_...)
    // carry the server too (Sam's phone was judged against "US").
    if (names.isEmpty) {
      try {
        final live = await c.routerClient?.wgShow() ?? const [];
        names.addAll(tunnelServerNamesFromLive([for (final p in live) if (p.isPeer) p.name]));
      } on Object {
        // The setting is used alone.
      }
    }
    return TestEnv(
      vpnCountries: vpnCountriesFor(c.config, names),
      otherConnections: await otherConnectionsFor(c.config),
      config: c.config,
      web: _http,
      client: c.routerClient,
      snapshot: c.snapshot,
      deviceIp: _deviceIp,
      expected: _expected,
      target: c.routerTarget,
      route: c.routerRoute,
      atHome: c.atHome,
    );
  }

  Future<void> _runAll() async {
    // Mark as running BEFORE the first await: a quick double tap used to
    // start two runs (two history entries in the same minute).
    if (_running.isNotEmpty) return;
    setState(() {
      _running.addAll(allSecurityTests.map((t) => t.id));
      _results.clear();
    });
    final TestEnv env;
    try {
      await c.refresh();
      env = await _env();
      _tunnelEnv = _appOutsideVpn ? _throughTunnel(env) : null;
    } on Object {
      if (mounted) setState(_running.clear);
      rethrow;
    }
    // Router-side checks in parallel; outside checks one after another so
    // they don't skew each other (bufferbloat last: it loads the line).
    final router = allSecurityTests.where((t) => !t.external);
    final outside = allSecurityTests.where((t) => t.external && t.id != 'bufferbloat');
    await Future.wait([
      for (final t in router) _runOne(t, env),
      () async {
        for (final t in outside) {
          await _runOne(t, env);
        }
      }(),
    ]);
    if (_tunnelEnv != null) await _tunnelChecks(env, _tunnelEnv!);
    await _runOne(allSecurityTests.firstWhere((t) => t.id == 'bufferbloat'), env);
    final run = TestRun(DateTime.now(), securityScore(_results.values.toList(), securityTestWeights),
        [for (final t in [...allSecurityTests, ..._extraTests]) ?_results[t.id]]);
    _history = [run, ..._history].take(testHistoryMax).toList();
    await c.prefs.setString(testHistoryKey, encodeHistory(_history));
    if (mounted) setState(() => _lastRun = run.at);
  }

  TestEnv? _tunnelEnv;

  /// The test environment through the phone's own tunnel: Proton (with
  /// Proton's DNS) in Home + Proton, the home tunnel (with the house DNS) in
  /// Everything.
  TestEnv _throughTunnel(TestEnv env) {
    final dual = c.config.mode == 'dual';
    final dns = dual ? protonDnsServer : (systemVpnDns(c.config) ?? c.config.routerTunnelIp ?? '');
    return env.withWeb(NativeHttpClient(via: dual ? 'proton' : 'home', dns: dns), expected: ExpectedPath.vpn);
  }

  /// v2.3.5: tunnel vs the phone's own network, and Android's kill switch.
  Future<void> _tunnelChecks(TestEnv bare, TestEnv tunnel) async {
    String? tun, raw;
    try {
      tun = await tunnel.quick.publicIp();
    } on Object {
      tun = null;
    }
    try {
      raw = await bare.quick.publicIp();
    } on Object {
      raw = null;
    }
    final differ = tun != null && raw != null && tun != raw;
    final (alwaysOn, lockdown) = await AndroidSystemVpn().alwaysOn();
    if (!mounted) return;
    setState(() {
      _results['tunnel_vs_phone'] = SecurityTestResult(
        id: 'tunnel_vs_phone',
        title: 'Tunnel vs phone network',
        group: TestGroup.leaks,
        external: true,
        status: tun == null || raw == null ? TestStatus.warn : (differ ? TestStatus.pass : TestStatus.fail),
        summary: tun == null || raw == null
            ? 'Could not reach both paths to compare.'
            : differ
                ? 'Apps leave through the tunnel ($tun), not the mobile network ($raw).'
                : 'The tunnel shows the same address as the mobile network ($raw) - traffic is going around it.',
      );
      _results['always_on'] = SecurityTestResult(
        id: 'always_on',
        title: 'Phone kill switch',
        group: TestGroup.leaks,
        status: alwaysOn == null
            ? TestStatus.info
            : (alwaysOn && (lockdown ?? false) ? TestStatus.pass : TestStatus.warn),
        summary: alwaysOn == null
            ? 'Android didn\'t say (needs Android 10+ and the VPN running).'
            : alwaysOn && (lockdown ?? false)
                ? 'Always-on VPN and "Block connections without VPN" are on.'
                : 'Turn on Always-on VPN${(lockdown ?? false) ? '' : ' and "Block connections without VPN"'} for Cybervulcan, '
                    'or apps go around the VPN whenever it is down.',
      );
    });
  }

  /// v2.3.1: in Home + Proton / Everything this app is left out of its own
  /// phone VPN, so outside checks would only see the bare mobile network.
  bool get _appOutsideVpn =>
      Platform.isAndroid &&
      (c.config.mode == 'dual' || c.config.mode == 'everything') &&
      c.homeLink.state == HomeLinkState.connected &&
      c.homeLink.mode != 'athome'; // v2.3.6: at home nothing goes through the phone's tunnels

  Future<void> _runOne(SecurityTest t, [TestEnv? env]) async {
    // v2.3.5: in Home + Proton / Everything the app is outside its own VPN,
    // so the outside leak checks run through the tunnel the VPN uses.
    final viaTunnel = t.external && t.id != 'bufferbloat' && _tunnelEnv != null;
    final e = viaTunnel ? _tunnelEnv! : (env ?? await _env());
    if (mounted) setState(() => _running.add(t.id));
    var r = await runSecurityTest(t, e);
    if (viaTunnel) {
      r = SecurityTestResult(
        id: r.id,
        title: r.title,
        group: r.group,
        status: r.status,
        external: r.external,
        summary: 'Through the phone\'s tunnel: ${r.summary}',
        details: r.details,
      );
    }
    if (!mounted) return;
    setState(() {
      _results[t.id] = r;
      _running.remove(t.id);
    });
  }

  int? get _score => _results.isEmpty ? null : securityScore(_results.values.toList(), securityTestWeights);

  String get _deviceName => Platform.isAndroid ? 'Phone' : 'PC';

  void _copyReport(TestRun run) {
    Clipboard.setData(ClipboardData(text: testReport(run, device: '$_deviceName ${_deviceIp ?? ''}'.trim())));
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Report copied - no secrets in it')));
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final cfg = c.config;
    final busy = _running.isNotEmpty;
    final current = TestRun(_lastRun ?? DateTime.now(), _score, [for (final x in [...allSecurityTests, ..._extraTests]) ?_results[x.id]]);
    return ListView(
      padding: const EdgeInsets.all(16),
      children: [
        _ScoreCard(
          score: _score,
          running: busy,
          lastRun: _lastRun,
          counts: {
            for (final s in TestStatus.values) s: _results.values.where((r) => r.status == s).length,
          },
          onRun: busy ? null : _runAll,
          onCopy: _results.isEmpty ? null : () => _copyReport(current),
          chips: [
            _chip(Icons.devices, '$_deviceName ${_deviceIp ?? (_detected ? '(not on a house network)' : '(checking...)')}'),
            _chip(Icons.alt_route, 'Expected: ${switch (_expected) {
              ExpectedPath.vpn => 'VPN',
              ExpectedPath.direct => 'direct',
              ExpectedPath.unknown => 'unknown',
            }}'),
            if (_deviceIp != null) _chip(Icons.lan, networkNameFor(_deviceIp!, cfg.networks) ?? 'other network'),
            _chip(cfg.externalTests ? Icons.public : Icons.public_off,
                cfg.externalTests ? 'Outside checks on' : 'Router-only mode'),
          ],
        ),
        for (final g in TestGroup.values) ...[
          const SizedBox(height: 20),
          Text(g.label, style: t.titleMedium),
          const SizedBox(height: 8),
          Card(
            child: Column(children: [
              for (final test in [
                ...allSecurityTests,
                ..._extraTests.where((x) => _results.containsKey(x.id)),
              ].where((x) => x.group == g))
                _TestTile(
                  test: test,
                  result: _results[test.id],
                  running: _running.contains(test.id),
                  onRun: busy ? null : () => _extraTests.contains(test) ? _runAll() : _runOne(test),
                ),
            ]),
          ),
        ],
        const SizedBox(height: 20),
        if (_history.length > 1) ...[
          Row(children: [
            Expanded(child: Text('History', style: t.titleMedium)),
            TextButton.icon(
              onPressed: busy
                  ? null
                  : () async {
                      // Keep the latest run (it is what the page shows).
                      final keep = _history.take(1).toList();
                      await c.prefs.setString(testHistoryKey, encodeHistory(keep));
                      if (mounted) setState(() => _history = keep);
                    },
              icon: const Icon(Icons.delete_sweep_outlined, size: 18),
              label: const Text('Clear history'),
            ),
          ]),
          const SizedBox(height: 8),
          Card(
            child: Column(children: [
              for (final run in _history.take(8))
                ListTile(
                  dense: true,
                  leading: _ScoreBadge(score: run.score),
                  title: Text(run.at.toLocal().toString().substring(0, 16)),
                  subtitle: Text(_countsLine(run.results)),
                  trailing: IconButton(
                    tooltip: 'Copy report',
                    icon: const Icon(Icons.copy, size: 18),
                    onPressed: () => _copyReport(run),
                  ),
                ),
            ]),
          ),
          const SizedBox(height: 20),
        ],
        Text('How these tests work', style: t.titleSmall),
        const SizedBox(height: 4),
        Text(
          '- Router checks ask your router directly - nothing leaves the house.\n'
          '- Outside checks (HTTPS only) use api.ipify.org, ipwho.is (ipapi.co as a fallback), bash.ws, '
          'Akamai whoami and Cloudflare speed (Vultr test files as a fallback). On the VPN they only see '
          'the ${cfg.vpnName} exit, never your home IP. '
          'Turn them off in Settings > Tests & privacy.\n'
          '- Country matching is a heuristic: a ${cfg.vpnName} server in ${cfg.homeCountryCode} would look "direct".\n'
          '- ${Platform.isAndroid ? 'On mobile data the phone is not on a house network, so leak results are informational.' : 'Results reflect this PC only.'}',
          style: t.bodySmall,
        ),
      ],
    );
  }

  String _countsLine(List<SecurityTestResult> rs) {
    int n(TestStatus s) => rs.where((r) => r.status == s).length;
    return '${n(TestStatus.pass)} passed, ${n(TestStatus.warn)} warnings, ${n(TestStatus.fail)} failed';
  }

  Widget _chip(IconData icon, String label) => Chip(
        avatar: Icon(icon, size: 16, color: OpnColors.textSoft),
        label: Text(label, style: const TextStyle(fontSize: 12)),
        visualDensity: VisualDensity.compact,
      );
}

(Color, IconData, String) statusLook(TestStatus s) => switch (s) {
      TestStatus.pass => (OpnColors.green, Icons.check_circle, 'PASS'),
      TestStatus.warn => (OpnColors.amber, Icons.warning_amber_rounded, 'WARN'),
      TestStatus.fail => (OpnColors.red, Icons.cancel, 'FAIL'),
      TestStatus.skip => (OpnColors.grey, Icons.remove_circle_outline, 'SKIPPED'),
      TestStatus.info => (OpnColors.glassCyan, Icons.info_outline, 'INFO'),
    };

Color scoreColor(int? score) => score == null
    ? OpnColors.grey
    : score >= 85
        ? OpnColors.green
        : score >= 60
            ? OpnColors.amber
            : OpnColors.red;

class _ScoreCard extends StatelessWidget {
  const _ScoreCard({
    required this.score,
    required this.running,
    required this.lastRun,
    required this.counts,
    required this.onRun,
    required this.onCopy,
    required this.chips,
  });

  final int? score;
  final bool running;
  final DateTime? lastRun;
  final Map<TestStatus, int> counts;
  final VoidCallback? onRun;
  final VoidCallback? onCopy;
  final List<Widget> chips;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context).textTheme;
    final color = scoreColor(score);
    final ring = SizedBox(
      width: 112,
      height: 112,
      child: Stack(alignment: Alignment.center, children: [
        SizedBox.expand(
          child: CircularProgressIndicator(
            value: running ? null : (score ?? 0) / 100,
            strokeWidth: 9,
            backgroundColor: OpnColors.border,
            color: color,
          ),
        ),
        Column(mainAxisSize: MainAxisSize.min, children: [
          Text(score == null ? '--' : scoreGrade(score!),
              style: t.headlineMedium?.copyWith(fontWeight: FontWeight.w800, color: color)),
          Text(score == null ? 'not run' : '$score / 100', style: t.bodySmall),
        ]),
      ]),
    );
    final info = Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('Security check', style: t.titleLarge),
      const SizedBox(height: 4),
      Text(
        running
            ? 'Running... router checks first, then outside checks.'
            : lastRun == null
                ? 'Leaks, kill switch, tunnels, encrypted DNS, certificate and line quality.'
                : 'Last run ${lastRun!.toLocal().toString().substring(0, 16)} - '
                    '${counts[TestStatus.pass]} passed, ${counts[TestStatus.warn]} warnings, '
                    '${counts[TestStatus.fail]} failed',
        style: t.bodyMedium?.copyWith(color: OpnColors.textSoft),
      ),
      const SizedBox(height: 12),
      Wrap(spacing: 8, runSpacing: 8, children: [
        FilledButton.icon(
          onPressed: onRun,
          icon: running
              ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
              : const Icon(Icons.play_arrow),
          label: const Text('Run all'),
        ),
        OutlinedButton.icon(onPressed: onCopy, icon: const Icon(Icons.copy, size: 18), label: const Text('Copy report')),
      ]),
    ]);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          LayoutBuilder(builder: (context, box) {
            if (box.maxWidth < 420) {
              return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Center(child: ring),
                const SizedBox(height: 12),
                info,
              ]);
            }
            return Row(children: [ring, const SizedBox(width: 20), Expanded(child: info)]);
          }),
          const SizedBox(height: 12),
          Wrap(spacing: 6, runSpacing: 6, children: chips),
        ]),
      ),
    );
  }
}

class _ScoreBadge extends StatelessWidget {
  const _ScoreBadge({required this.score});
  final int? score;

  @override
  Widget build(BuildContext context) {
    final color = scoreColor(score);
    return CircleAvatar(
      radius: 18,
      backgroundColor: color.withValues(alpha: 0.18),
      child: Text(score == null ? '-' : scoreGrade(score!),
          style: TextStyle(color: color, fontWeight: FontWeight.w800, fontSize: 13)),
    );
  }
}

class _TestTile extends StatelessWidget {
  const _TestTile({required this.test, required this.result, required this.running, required this.onRun});

  final SecurityTest test;
  final SecurityTestResult? result;
  final bool running;
  final VoidCallback? onRun;

  @override
  Widget build(BuildContext context) {
    final r = result;
    final (color, icon, label) = r == null ? (OpnColors.grey, Icons.radio_button_unchecked, '') : statusLook(r.status);
    final leading = running
        ? const SizedBox(width: 24, height: 24, child: CircularProgressIndicator(strokeWidth: 2.5))
        : Icon(icon, color: color);
    final subtitle = running ? 'Running...' : (r?.summary ?? (test.external ? 'Outside check - not run yet' : 'Router check - not run yet'));
    final trailing = Row(mainAxisSize: MainAxisSize.min, children: [
      if (r != null && !running)
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
          decoration: BoxDecoration(color: color.withValues(alpha: 0.15), borderRadius: BorderRadius.circular(8)),
          child: Text(label, style: TextStyle(color: color, fontSize: 11, fontWeight: FontWeight.w700)),
        ),
      IconButton(tooltip: 'Run this test', icon: const Icon(Icons.replay, size: 20), onPressed: onRun),
    ]);
    final details = r?.details.where((d) => d.isNotEmpty).toList() ?? const <String>[];
    if (details.isEmpty) {
      return ListTile(leading: leading, title: Text(test.title), subtitle: Text(subtitle), trailing: trailing);
    }
    return ExpansionTile(
      leading: leading,
      title: Text(test.title),
      subtitle: Text(subtitle),
      trailing: trailing,
      shape: const Border(),
      collapsedShape: const Border(),
      childrenPadding: const EdgeInsets.fromLTRB(56, 0, 16, 12),
      expandedCrossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final d in details)
          Padding(
            padding: const EdgeInsets.only(bottom: 4),
            child: SelectableText(d, style: const TextStyle(fontFamily: 'monospace', fontSize: 12, color: OpnColors.textSoft)),
          ),
      ],
    );
  }
}

/// Desktop only: this device's IPv4 connections outside the house networks
/// (e.g. a second Wi-Fi). Its internet may go that way instead of the router
/// (21 Nov: PC on "Cabin 2 WiFi" next to the router link).
Future<List<String>> otherConnectionsFor(AppConfig cfg) async {
  if (!(Platform.isWindows || Platform.isLinux || Platform.isMacOS)) return const [];
  try {
    final out = <String>[];
    for (final i in await NetworkInterface.list(type: InternetAddressType.IPv4)) {
      final n = i.name.toLowerCase();
      if (const ['wintun', 'tailscale', 'wireguard', 'proton', 'vethernet', 'vmware', 'virtualbox', 'loopback', 'docker']
          .any(n.contains)) {
        continue;
      }
      for (final a in i.addresses) {
        final ip = a.address;
        if (ip.startsWith('169.254.') || ip.startsWith('127.')) continue;
        final o = ip.split('.').map(int.tryParse).toList();
        if (o.length == 4 && o[0] == 100 && (o[1] ?? 0) >= 64 && (o[1] ?? 0) < 128) continue; // Tailscale CGNAT
        if (networkNameFor(ip, cfg.networks) != null) continue;
        out.add('${i.name} ($ip)');
      }
    }
    return out;
  } on Object {
    return const [];
  }
}
