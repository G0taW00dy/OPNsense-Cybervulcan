import 'network_map.dart';
import 'wg_keys.dart';

/// Fields read from a standard wg-quick `.conf` (text or the text of a QR
/// code). Only the first [Peer] is used: Cybervulcan talks to one router.
class WgQuickImport {
  const WgQuickImport({
    this.privateKey,
    this.presharedKey,
    this.address,
    this.serverPublicKey,
    this.endpointHost,
    this.endpointPort,
    this.allowedIps,
    this.keepalive,
    this.warnings = const [],
  });

  /// Secret: goes to secure storage only, never into settings.
  final String? privateKey;

  /// Secret: goes to secure storage only, never into settings.
  final String? presharedKey;
  final String? address;
  final String? serverPublicKey;
  final String? endpointHost;
  final int? endpointPort;
  final String? allowedIps;
  final int? keepalive;
  final List<String> warnings;
}

/// Splits `host:port`, `[v6]:port` or `host` (port null).
(String, int?) splitHostPort(String s) {
  final t = s.trim();
  final v6 = RegExp(r'^\[([^\]]+)\](?::(\d+))?$').firstMatch(t);
  if (v6 != null) return (v6.group(1)!, int.tryParse(v6.group(2) ?? ''));
  final i = t.lastIndexOf(':');
  if (i > 0 && t.indexOf(':') == i) {
    return (t.substring(0, i), int.tryParse(t.substring(i + 1)));
  }
  return (t, null);
}

/// Parses wg-quick text. Throws [FormatException] when it is clearly not a
/// WireGuard configuration.
/// v2.2.5 (audit L5): longest configuration text accepted (a real one is
/// well under 2 KB; QR codes and pasted text are capped).
const wgQuickMaxLength = 8192;

WgQuickImport parseWgQuick(String text) {
  if (text.length > wgQuickMaxLength) {
    throw const FormatException('Too long for a WireGuard configuration.');
  }
  String? section;
  var peers = 0;
  final iface = <String, String>{};
  final peer = <String, String>{};
  for (final raw in text.split(RegExp(r'\r?\n'))) {
    final line = raw.split('#').first.trim();
    if (line.isEmpty) continue;
    final sec = RegExp(r'^\[(\w+)\]$').firstMatch(line);
    if (sec != null) {
      section = sec.group(1)!.toLowerCase();
      if (section == 'peer') peers++;
      continue;
    }
    final eq = line.indexOf('=');
    if (eq < 0) continue;
    final key = line.substring(0, eq).trim().toLowerCase();
    final value = line.substring(eq + 1).trim();
    if (section == 'interface') {
      iface[key] = value;
    } else if (section == 'peer' && peers == 1) {
      peer[key] = value;
    }
  }
  if (iface.isEmpty && peer.isEmpty) {
    throw const FormatException('Not a WireGuard configuration ([Interface] / [Peer] missing)');
  }
  final warnings = <String>[];
  if (peers > 1) warnings.add('Only the first [Peer] was used.');
  if (iface.containsKey('dns')) warnings.add('DNS is ignored: the app connects to the router by IP.');

  String? key(Map<String, String> m, String k, String label) {
    final v = m[k];
    if (v == null || v.isEmpty) return null;
    if (!isWireGuardKey(v)) {
      warnings.add('$label is not a valid WireGuard key and was ignored.');
      return null;
    }
    return v.trim();
  }

  String? address;
  final addr = iface['address'];
  if (addr != null) {
    // Prefer the IPv4 address; the app's tunnel is IPv4.
    for (final a in addr.split(',')) {
      final net = Ipv4Subnet.tryParse(a.trim());
      if (net != null) {
        address = a.trim().contains('/') ? a.trim() : '${a.trim()}/32';
        break;
      }
    }
    if (address == null) warnings.add('No IPv4 Address found.');
  }

  String? host;
  int? port;
  final ep = peer['endpoint'];
  if (ep != null && ep.isNotEmpty) {
    (host, port) = splitHostPort(ep);
    // A host name or IP only (letters, digits, dots, dashes, IPv6 colons).
    if (host.isEmpty || host.length > 253 || !RegExp(r'^[A-Za-z0-9.:-]+$').hasMatch(host)) {
      warnings.add('Endpoint host "${host.length > 40 ? '${host.substring(0, 40)}...' : host}" is not valid and was ignored.');
      host = null;
      port = null;
    }
    if (port != null && (port < 1 || port > 65535)) {
      warnings.add('Endpoint port $port is out of range and was ignored.');
      port = null;
    }
  }

  var ka = int.tryParse(peer['persistentkeepalive'] ?? '');
  if (ka != null && (ka < 0 || ka > 65535)) {
    warnings.add('PersistentKeepalive $ka is out of range and was ignored.');
    ka = null;
  }
  final allowed = peer['allowedips']
      ?.split(',')
      .map((e) => e.trim())
      .where((e) => e.isNotEmpty)
      .join(', ');
  if (allowed != null && (allowed.contains('0.0.0.0/0') || allowed.contains('::/0'))) {
    warnings.add('AllowedIPs is a full tunnel. The app only ever sends its router '
        'connection through the tunnel, so the router address alone is enough.');
  }

  return WgQuickImport(
    privateKey: key(iface, 'privatekey', 'PrivateKey'),
    presharedKey: key(peer, 'presharedkey', 'PresharedKey'),
    address: address,
    serverPublicKey: key(peer, 'publickey', 'PublicKey'),
    endpointHost: host,
    endpointPort: port,
    allowedIps: allowed,
    keepalive: ka,
    warnings: warnings,
  );
}

/// v2.3: what is missing from a Proton (or other provider) WireGuard config
/// for "Home + Proton", or null when it can be used.
String? protonConfProblem(WgQuickImport c) {
  if (c.privateKey == null || !isWireGuardKey(c.privateKey!)) return 'The config has no valid PrivateKey.';
  if (c.serverPublicKey == null || !isWireGuardKey(c.serverPublicKey!)) return 'The config has no valid server PublicKey.';
  if ((c.endpointHost ?? '').isEmpty) return 'The config has no Endpoint.';
  final a = (c.address ?? '').split(',').first.trim().split('/').first;
  if (ipv4ToInt(a) == null) return 'The config needs an IPv4 Address (e.g. 10.2.0.2/32).';
  return null;
}
