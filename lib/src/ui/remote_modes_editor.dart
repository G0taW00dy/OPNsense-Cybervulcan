import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';

import '../core/config.dart';
import '../core/controller.dart';
import '../core/remote_modes.dart';
import '../platform/vpn_modes.dart';
import 'qr_scan_page.dart';
import 'settings_page.dart' show HelpButton, InfoLine, WarningLine;

const _modesHelp = 'App only (default): only Cybervulcan talks to the router. Nothing else on this device changes '
    'and your VPN app can stay on.\n\n'
    'Home devices only: away from home, the addresses you list (for example the NAS: Synology Drive, Photos, '
    'file sharing) are reachable as if you were at home. Everything else goes the normal way.\n\n'
    'Everything via home: away from home, all traffic of this device goes to the house and leaves through the '
    'house\'s VPN tunnels (and its kill switch), DNS included. IPv6 is blocked so it can\'t leak around the house. '
    'The router must allow this device\'s tunnel address out through the house VPN gateway - see the guide.\n\n'
    'Home + Proton (Android): the home devices go through the home tunnel, everything else straight from the phone '
    'through your own Proton WireGuard config - full mobile speed and Proton at the same time, in one VPN slot. '
    'Home names are looked up by the router, all other names by Proton\'s DNS. IPv6 is blocked.\n\n'
    'Both VPN modes switch on by themselves when you are away and remote access is connected, and off again when '
    'you are home. They use the device\'s one VPN slot.';

const _shortModeLabels = {'app': 'App only', 'home': 'Home', 'dual': 'Proton', 'everything': 'Everything'};

/// v2.3.1: one-line descriptions for the mode list in Settings.
const _modeLines = {
  'app': 'Just this app reaches the router',
  'home': 'Home devices through home, internet direct',
  'dual': 'Home devices through home, internet through Proton',
  'everything': 'All traffic through home and the house VPN',
};

const _protonHelp = 'A WireGuard config from your VPN provider, e.g. Proton: account.protonvpn.com > Downloads > '
    'WireGuard configuration (platform Android or Router, pick a server, NetShield as you like). Paste the whole '
    'file. It is kept in secure storage only. Proton configs are for one server and expire - make a new one when '
    'Proton says so.';

const _domainsHelp = 'Names looked up by the router (through the home tunnel) instead of the phone\'s network - '
    'IPv4 only, so a mobile network\'s made-up IPv6 address is never tried. The router certificate\'s domain and '
    'home.arpa are always included; add others here, comma separated.';

const _dnsHelp = 'Where this device looks up names while "Everything via home" is on. Every lookup is sent '
    'through the tunnel to this server, whatever server an app asks.\n\n'
    'Empty: the router (its own resolver - with encrypted DNS it leaves through the house line).\n'
    '10.2.0.1: Proton\'s DNS inside the house tunnels - the same as devices on the house VPN network. The router '
    'must allow the remote tunnel to reach it through the VPN gateway (see the guide).';

const _devicesHelp = 'IPv4 addresses or subnets at home that this device should reach while away, separated by '
    'commas - for example 10.10.10.5 for the NAS, or 10.10.10.0/24 for the whole management network. The router '
    'itself is always included.\n\n'
    'The router has to let this device\'s tunnel address reach them (firewall rule on the WireGuard interface).\n\n'
    'Avoid subnets that are also common on other Wi-Fi networks (192.168.0.0/24, 192.168.1.0/24): '
    'while connected, those addresses would go home instead of to the local network.';

String _slotWarning(String vpnName) => Platform.isAndroid
    ? 'Uses the phone\'s VPN slot (${vpnName.isEmpty ? 'a VPN app' : 'the $vpnName app'} turns off). '
        'For a kill switch, turn on Always-on VPN and Block connections without VPN.'
    : Platform.isWindows
        // v2.1 Windows home link (vpn_modes_windows.dart).
        ? 'Each time this switches on, Windows asks for admin rights (UAC prompt) to add the "Cybervulcan" '
            'network adapter; it is removed again when this switches off or the app closes. A separate VPN app '
            'should be off while this is connected. The router\'s own pages stay reachable only through this app.'
        : 'Uses this computer\'s VPN slot: a separate VPN app should be off while this is connected.';

/// "What it carries" for remote access: App only / Home devices only /
/// Everything via home, plus the home-device list. Platform neutral: the
/// platform part is [SystemVpn] (controller.homeLink.vpn).
class RemoteModesEditor extends StatefulWidget {
  const RemoteModesEditor({super.key, required this.controller, required this.config, required this.onChanged});

  final CybervulcanController controller;
  final AppConfig config;
  final ValueChanged<AppConfig> onChanged;

  @override
  State<RemoteModesEditor> createState() => _RemoteModesEditorState();
}

class _RemoteModesEditorState extends State<RemoteModesEditor> {
  late final TextEditingController _devices = TextEditingController(text: widget.config.homeDevices);
  late final TextEditingController _dns = TextEditingController(text: widget.config.everythingDns);
  late final TextEditingController _domains = TextEditingController(text: widget.config.homeDomains);
  final TextEditingController _proton = TextEditingController();
  String? _protonMsg;
  bool _protonBusy = false;
  bool _protonReplace = false; // v2.3.1: paste box only opens on Replace
  bool? _permission; // null = not asked in this screen
  bool _silentRefusal = false; // v2.1.22: another app is the Always-on VPN

  HomeLink get _link => widget.controller.homeLink;

  @override
  void dispose() {
    _devices.dispose();
    _dns.dispose();
    _domains.dispose();
    _proton.dispose();
    super.dispose();
  }

  Future<void> _pick(String mode) async {
    widget.onChanged(widget.config.copyWith(remoteMode: mode));
    if (mode != 'app' && _link.vpn.isSupported) {
      // Ask for the VPN permission now, while the person is here.
      final vpn = _link.vpn;
      final ok = await vpn.prepare();
      final silent = !ok && vpn is AndroidSystemVpn && await vpn.lastRefusalSilent();
      if (mounted) {
        setState(() {
          _permission = ok;
          _silentRefusal = silent;
        });
      }
    }
  }

  Future<void> _saveProton({bool remove = false}) async {
    setState(() => _protonBusy = true);
    final err = await widget.controller.saveProtonConf(remove ? '' : _proton.text);
    if (!mounted) return;
    setState(() {
      _protonBusy = false;
      _protonMsg = err ?? (remove ? 'Removed.' : 'Saved.');
      if (err == null) {
        _proton.clear();
        _protonReplace = false;
      }
    });
    if (err == null) widget.onChanged(widget.config.copyWith(protonConfName: widget.controller.config.protonConfName));
  }

  Future<void> _scanProton() async {
    final text = await QrScanPage.scan(context,
        title: 'Scan Proton config', hint: 'Proton: Downloads > WireGuard configuration > show the QR code');
    if (text == null || !mounted) return;
    _proton.text = text;
    await _saveProton();
  }

  @override
  Widget build(BuildContext context) {
    final cfg = widget.config;
    final mode = cfg.mode;
    final t = Theme.of(context).textTheme;
    final status = _link.describe();
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const SizedBox(height: 8),
      Row(children: [
        Text('What it carries', style: t.titleSmall),
        const HelpButton(title: 'What remote access carries', text: _modesHelp, small: true),
      ]),
      const SizedBox(height: 4),
      // v2.3.1: a list, not 4 squeezed segments (labels wrapped mid-word).
      for (final e in remoteModeLabels.entries)
        ListTile(
          dense: true,
          contentPadding: EdgeInsets.zero,
          visualDensity: VisualDensity.compact,
          enabled: modeUnavailable(cfg, e.key) == null || e.key == mode,
          leading: Icon(e.key == mode ? Icons.radio_button_checked : Icons.radio_button_unchecked,
              color: e.key == mode ? Theme.of(context).colorScheme.primary : null),
          title: Text(e.value),
          subtitle: Text(modeUnavailable(cfg, e.key) ?? _modeLines[e.key] ?? ''),
          onTap: e.key == mode ? null : () => unawaited(_pick(e.key)),
        ),
      const SizedBox(height: 12),
      if (mode == 'home' || mode == 'dual')
        Padding(
          padding: const EdgeInsets.only(bottom: 12),
          child: TextFormField(
            controller: _devices,
            minLines: 1,
            maxLines: 4,
            decoration: const InputDecoration(
              labelText: 'Home devices',
              hintText: '10.10.10.5, 10.10.10.0/24',
              suffixIcon: HelpButton(title: 'Home devices', text: _devicesHelp),
            ),
            autovalidateMode: AutovalidateMode.onUserInteraction,
            validator: (v) => homeDevicesError(v ?? '', required: mode == 'home'),
            onChanged: (v) => widget.onChanged(widget.config.copyWith(homeDevices: v.trim())),
          ),
        ),
      if (mode == 'home' && Platform.isAndroid) ...[
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          dense: true,
          title: const Text('Carry all apps'),
          subtitle: const Text('Internet still goes straight out. Needed for Android\'s "Block connections without VPN".'),
          value: cfg.homeAllTraffic,
          onChanged: (v) => widget.onChanged(widget.config.copyWith(homeAllTraffic: v)),
        ),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          dense: true,
          title: const Text('Encrypted DNS (Quad9)'),
          subtitle: const Text('Other names are looked up over DNS-over-TLS, like the router does. Off = the mobile network\'s DNS.'),
          value: cfg.encryptedDns,
          onChanged: (v) => widget.onChanged(widget.config.copyWith(encryptedDns: v)),
        ),
      ],
      if ((mode == 'home' || mode == 'dual') && allowedHomeCidrs(cfg).isNotEmpty)
        InfoLine('Also through home (tunnel Allowed IPs): ${allowedHomeCidrs(cfg).join(', ')}'),
      if ((mode == 'home' || mode == 'dual') && Platform.isAndroid)
        Padding(
          padding: const EdgeInsets.only(bottom: 12),
          child: TextFormField(
            controller: _domains,
            decoration: InputDecoration(
              labelText: 'Home names (optional)',
              hintText: cfg.homeDnsSuffixes.join(', '),
              suffixIcon: const HelpButton(title: 'Home names', text: _domainsHelp),
            ),
            onChanged: (v) => widget.onChanged(widget.config.copyWith(homeDomains: v.trim())),
          ),
        ),
      if (mode == 'dual') ...[
        if (cfg.protonConfName.isNotEmpty && !_protonReplace)
          Row(children: [
            Expanded(child: InfoLine('Proton server ${widget.controller.protonServerLabel()}')),
            TextButton(onPressed: () => setState(() => _protonReplace = true), child: const Text('Replace')),
            TextButton(onPressed: _protonBusy ? null : () => _saveProton(remove: true), child: const Text('Remove')),
          ])
        else ...[
          InfoLine(cfg.protonConfName.isEmpty
              ? 'No Proton WireGuard config saved yet - scan its QR code or paste it.'
              : 'Scan or paste a new config to replace ${cfg.protonConfName}.'),
          TextField(
            controller: _proton,
            minLines: 3,
            maxLines: 8,
            enableSuggestions: false,
            autocorrect: false,
            decoration: const InputDecoration(
              labelText: 'Proton WireGuard config',
              hintText: '[Interface]\nPrivateKey = ...\n[Peer]\n...',
              suffixIcon: HelpButton(title: 'Proton WireGuard config', text: _protonHelp),
            ),
          ),
          Wrap(spacing: 4, children: [
            TextButton.icon(
                onPressed: _protonBusy ? null : _scanProton,
                icon: const Icon(Icons.qr_code_scanner),
                label: const Text('Scan QR')),
            TextButton(onPressed: _protonBusy ? null : _saveProton, child: const Text('Use this config')),
            if (_protonReplace)
              TextButton(onPressed: () => setState(() => _protonReplace = false), child: const Text('Cancel')),
          ]),
        ],
        // v2.3.5: pick this phone's server from the router's list (the phone
        // keeps its own Proton key; only the server changes).
        if (cfg.protonConfName.isNotEmpty && widget.controller.cachedServers().isNotEmpty) ...[
          Text('Phone server (from the router\'s list)', style: Theme.of(context).textTheme.bodySmall),
          const SizedBox(height: 4),
          Wrap(spacing: 6, runSpacing: 6, children: [
            for (final sv in widget.controller.cachedServers())
              ChoiceChip(
                label: Text(sv.city == null || sv.city!.isEmpty ? sv.name : '${sv.city} ${sv.name}'),
                selected: cfg.protonConfName.split(':').first == sv.entryIp,
                onSelected: _protonBusy
                    ? null
                    : (_) async {
                        setState(() => _protonBusy = true);
                        final err = await widget.controller.setProtonServer(sv);
                        if (!mounted) return;
                        setState(() {
                          _protonBusy = false;
                          _protonMsg = err ?? 'Phone now uses ${sv.name}.';
                        });
                        if (err == null) {
                          widget.onChanged(widget.config.copyWith(protonConfName: widget.controller.config.protonConfName));
                        }
                      },
              ),
          ]),
          const SizedBox(height: 8),
        ],
        if (_protonMsg != null) Text(_protonMsg!, style: Theme.of(context).textTheme.bodySmall),
        const SizedBox(height: 8),
      ],
      if (mode != 'app') ...[
        if (!_link.vpn.isSupported)
          WarningLine(_link.vpn.unsupportedReason ?? 'Not available on this device.')
        else ...[
          WarningLine(_slotWarning(cfg.vpnName.trim())),
          if (Platform.isAndroid && mode == 'home' && !cfg.homeAllTraffic)
            const InfoLine('With "Block connections without VPN" on, turn on "Carry all apps" above - otherwise the internet is blocked.'),
          if (_link.vpn case final AndroidSystemVpn v)
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                icon: const Icon(Icons.settings_outlined),
                label: const Text('Android VPN settings'),
                onPressed: () => unawaited(v.openVpnSettings()),
              ),
            ),
          // v2.1.22: the warning goes once the VPN is connected (the
          // permission was given later, e.g. from the Status banner).
          if (_permission == false && _silentRefusal && _link.state != HomeLinkState.connected) ...[
            const WarningLine(silentVpnRefusalText),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                icon: const Icon(Icons.settings_outlined),
                label: const Text('Open VPN settings'),
                onPressed: () {
                  final v = _link.vpn;
                  if (v is AndroidSystemVpn) unawaited(v.openVpnSettings());
                },
              ),
            ),
          ] else if (_permission == false && _link.state != HomeLinkState.connected)
            const WarningLine('VPN permission was not given - tap the mode again to allow it.'),
        ],
        if (mode == 'everything') ...[
          if (Platform.isWindows)
            const InfoLine('If the app or PC stops unexpectedly, traffic goes out directly until the app runs '
                'again - there is no Windows-wide kill switch.'),
          // v2.2.1: which DNS server the tunnel uses in this mode.
          Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: TextFormField(
              controller: _dns,
              decoration: const InputDecoration(
                labelText: 'DNS server (optional)',
                hintText: 'Empty = the router; 10.2.0.1 = Proton',
                suffixIcon: HelpButton(title: 'DNS for Everything via home', text: _dnsHelp),
              ),
              autovalidateMode: AutovalidateMode.onUserInteraction,
              validator: (v) => everythingDnsError(v ?? ''),
              onChanged: (v) => widget.onChanged(widget.config.copyWith(everythingDns: v.trim())),
            ),
          ),
        ],
        for (final p in remoteModeProblems(cfg)) WarningLine(p),
        if (modeUnavailable(cfg, mode) case final why?) WarningLine(why),
        if (status != null)
          Row(children: [
            Expanded(child: InfoLine(status)),
            if (_link.state == HomeLinkState.error)
              TextButton(
                onPressed: () async {
                  await _link.retry(widget.controller.config, widget.controller.snapshot.link);
                  if (mounted) setState(() {});
                },
                child: const Text('Try again'),
              ),
          ]),
      ],
    ]);
  }
}

/// Why [mode] can't run with these settings on this platform (v2.1.2: the
/// review fenced these off; the UI now says so up front), or null.
String? modeUnavailable(AppConfig cfg, String mode, {bool? windows}) {
  final win = windows ?? Platform.isWindows;
  if (mode == 'app') return null;
  if (mode == 'dual' && win) return '"Home + Proton" is on Android only for now.';
  if (win && cfg.transport == 'tailscale') return 'On Windows the home link works over WireGuard only for now.';
  if (mode == 'everything' && cfg.transport == 'tailscale') {
    return '"Everything via home" needs the WireGuard engine for now (Tailscale exit node not supported yet).';
  }
  return null;
}

/// v2.3: the remote-access mode on the Status page, so switching (e.g. to
/// "Home + Proton" when leaving home) doesn't need a trip through Settings.
class QuickModeSwitch extends StatefulWidget {
  const QuickModeSwitch({super.key, required this.controller});

  final CybervulcanController controller;

  @override
  State<QuickModeSwitch> createState() => _QuickModeSwitchState();
}

class _QuickModeSwitchState extends State<QuickModeSwitch> {
  bool _busy = false;
  String? _note;

  Future<void> _pick(String mode) async {
    final c = widget.controller;
    setState(() {
      _busy = true;
      _note = null;
    });
    try {
      await c.saveSettings(c.config.copyWith(remoteMode: mode));
      if (mode != 'app' && c.homeLink.vpn.isSupported) {
        final ok = await c.homeLink.vpn.prepare();
        if (!ok) _note = 'VPN permission was not given - tap the mode again to allow it.';
      }
      final problems = remoteModeProblems(c.config);
      if (problems.isNotEmpty) _note = '${problems.first} (Settings > Remote access)';
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final cfg = c.config;
    if (!cfg.remoteEnabled || !c.homeLink.vpn.isSupported) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.only(top: 12),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('Remote access carries', style: Theme.of(context).textTheme.titleSmall),
        const SizedBox(height: 4),
        SegmentedButton<String>(
          showSelectedIcon: false,
          segments: [
            for (final e in remoteModeLabels.entries)
              ButtonSegment(
                value: e.key,
                label: Text(_shortModeLabels[e.key] ?? e.value, textAlign: TextAlign.center),
                tooltip: e.value,
                enabled: !_busy && (modeUnavailable(cfg, e.key) == null || e.key == cfg.mode),
              ),
          ],
          selected: {cfg.mode},
          onSelectionChanged: (v) => unawaited(_pick(v.first)),
        ),
        if (_note != null) WarningLine(_note!),
      ]),
    );
  }
}
