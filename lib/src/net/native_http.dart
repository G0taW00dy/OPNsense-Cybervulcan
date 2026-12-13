import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';

import 'package:ffi/ffi.dart';
import 'package:http/http.dart' as http;

import 'tunnel.dart' show NativeTunnel;

typedef _StrIn = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _FreeC = Void Function(Pointer<Utf8>);
typedef _FreeD = void Function(Pointer<Utf8>);

/// v2.3.5: HTTP through the same paths the phone VPN uses ("proton" = the
/// phone's Proton tunnel, "home" = the home tunnel), with names looked up by
/// [dns] through that path. The app is outside its own VPN, so this is how
/// the security tests see what other apps get. Runs the blocking native call
/// on a helper isolate.
class NativeHttpClient extends http.BaseClient {
  NativeHttpClient({required this.via, required this.dns, this.timeout = const Duration(seconds: 15)});

  final String via;
  final String dns;
  final Duration timeout;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final body = await request.finalize().toBytes();
    final spec = jsonEncode({
      'url': request.url.toString(),
      'method': request.method,
      'headers': request.headers,
      if (body.isNotEmpty) 'body': base64Encode(body),
      'via': via,
      'dns': dns,
      'timeoutMs': timeout.inMilliseconds,
    });
    final out = await Isolate.run(() => _call(spec));
    final j = jsonDecode(out) as Map<String, dynamic>;
    final err = j['error'] as String?;
    if (err != null && err.isNotEmpty) throw http.ClientException(err, request.url);
    final bytes = base64Decode((j['body'] as String?) ?? '');
    final headers = <String, String>{
      for (final e in ((j['headers'] as Map?) ?? const {}).entries) '${e.key}': '${e.value}',
    };
    return http.StreamedResponse(Stream.value(bytes), (j['status'] as num?)?.toInt() ?? 0,
        headers: headers, request: request, contentLength: bytes.length);
  }

  static String _call(String spec) {
    final lib = DynamicLibrary.open(NativeTunnel.libraryName);
    final fetch = lib.lookupFunction<_StrIn, _StrIn>('cvwg_fetch');
    final free = lib.lookupFunction<_FreeC, _FreeD>('cvwg_free');
    final arg = spec.toNativeUtf8();
    try {
      final p = fetch(arg);
      try {
        return p.toDartString();
      } finally {
        free(p);
      }
    } finally {
      malloc.free(arg);
    }
  }
}
