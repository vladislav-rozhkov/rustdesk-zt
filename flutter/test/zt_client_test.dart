import 'package:flutter_hbb/models/server_model.dart';
import 'package:flutter_test/flutter_test.dart';

Map<String, dynamic> _clientJson() => {
      'id': 1,
      'authorized': false,
      'is_file_transfer': false,
      'is_view_camera': false,
      'port_forward': '',
      'name': 'Helpdesk PC',
      'peer_id': '123456789',
      'keyboard': true,
      'clipboard': true,
      'audio': true,
      'file': true,
      'restart': true,
      'recording': false,
      'block_input': false,
      'disconnected': false,
      'from_switch': false,
      'in_voice_call': false,
      'incoming_voice_call': false,
    };

void main() {
  test('Client.fromJson parses the zt identity', () {
    final json = _clientJson()
      ..['zt'] = {
        'user': 'alice',
        'groups': ['helpdesk', 'admins'],
        'device_id': 'dev-1',
        'device_subject': 'CN=dev-1',
        'device_fingerprint': 'ab' * 32,
        'lab': true,
        'unregistered': true,
        'unreliable_clock': true,
        'bundle_expired': false,
        'change_pending': true,
        'confirm_presence': true,
      };
    final zt = Client.fromJson(json).zt;
    expect(zt, isNotNull);
    expect(zt!.user, 'alice');
    expect(zt.groups, ['helpdesk', 'admins']);
    expect(zt.deviceSubject, 'CN=dev-1');
    expect(zt.deviceFingerprint, 'ab' * 32);
    expect(zt.lab && zt.unregistered && zt.unreliableClock, isTrue);
    expect(zt.changePending && zt.confirmPresence, isTrue);
    expect(zt.bundleExpired, isFalse);
  });

  test('Client.fromJson without zt leaves it null', () {
    expect(Client.fromJson(_clientJson()).zt, isNull);
    expect(Client.fromJson(_clientJson()..['zt'] = null).zt, isNull);
  });
}
