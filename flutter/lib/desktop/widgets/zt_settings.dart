import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:get/get.dart';

import '../../common.dart';
import '../../models/platform_model.dart';

String _formatDate(dynamic secs) {
  if (secs is! num) return '';
  final d = DateTime.fromMillisecondsSinceEpoch(secs.toInt() * 1000).toLocal();
  String two(int v) => v.toString().padLeft(2, '0');
  return '${d.year}-${two(d.month)}-${two(d.day)} ${two(d.hour)}:${two(d.minute)}';
}

/// Content of the "Zero trust" card in the security settings.
class ZtSettingsSection extends StatefulWidget {
  const ZtSettingsSection({Key? key}) : super(key: key);

  @override
  State<ZtSettingsSection> createState() => _ZtSettingsSectionState();
}

class _ZtSettingsSectionState extends State<ZtSettingsSection> {
  Map<String, dynamic>? _status;
  Timer? _timer;
  bool _operatorBusy = false;
  bool _deviceBusy = false;
  String _operatorError = '';

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Map<String, dynamic>? get _device {
    final d = _status?['device'];
    return d is Map<String, dynamic> ? d : null;
  }

  Future<void> _refresh() async {
    Map<String, dynamic>? status;
    try {
      final s = jsonDecode(await bind.mainZtStatus());
      if (s is Map<String, dynamic>) status = s;
    } catch (_) {}
    if (!mounted) return;
    setState(() => _status = status);
    _updatePolling();
  }

  void _updatePolling() {
    final d = _device;
    final active = d != null && (d['stage'] == 'pending' || d['running'] == true);
    if (active && _timer == null) {
      _timer = Timer.periodic(const Duration(seconds: 3), (_) => _refresh());
    } else if (!active) {
      _timer?.cancel();
      _timer = null;
    }
  }

  void _applyDevice(String json) {
    try {
      final d = jsonDecode(json);
      if (d is Map<String, dynamic>) {
        final status = Map<String, dynamic>.from(_status ?? {});
        if (d.containsKey('error') && !d.containsKey('stage')) {
          final device = Map<String, dynamic>.from(_device ?? {});
          device['error'] = d['error'];
          status['device'] = device;
        } else {
          status['device'] = d;
        }
        if (mounted) setState(() => _status = status);
      }
    } catch (_) {}
    _updatePolling();
  }

  Future<void> _enrollDevice() async {
    setState(() => _deviceBusy = true);
    final r = await bind.mainZtEnrollDevice();
    if (!mounted) return;
    setState(() => _deviceBusy = false);
    _applyDevice(r);
  }

  Future<void> _cancelDevice() async {
    setState(() => _deviceBusy = true);
    final r = await bind.mainZtCancelDeviceEnrollment();
    if (!mounted) return;
    setState(() => _deviceBusy = false);
    _applyDevice(r);
  }

  Future<void> _enrollOperator() async {
    setState(() {
      _operatorBusy = true;
      _operatorError = '';
    });
    final err = await bind.mainZtEnrollOperator();
    if (!mounted) return;
    setState(() {
      _operatorBusy = false;
      _operatorError = err;
    });
    await _refresh();
  }

  @override
  Widget build(BuildContext context) {
    final status = _status;
    if (status == null) return const SizedBox.shrink();
    if (status['error'] != null) {
      return _error(status['error'].toString());
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (status['lab'] == true) _labBadge(),
        _buildDevice(context),
        const Divider(),
        _buildOperator(context, status['operator']),
      ],
    ).marginOnly(left: 15);
  }

  Widget _error(String text) => Text(text,
      style: TextStyle(color: Theme.of(context).colorScheme.error));

  Widget _labBadge() => Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
        margin: const EdgeInsets.only(bottom: 6),
        decoration: BoxDecoration(
            color: Colors.orange, borderRadius: BorderRadius.circular(10)),
        child: Text(translate('Lab build'),
            style: const TextStyle(color: Colors.white, fontSize: 12)),
      );

  Widget _buildDevice(BuildContext context) {
    final d = _device;
    if (d == null) return const SizedBox.shrink();
    final stage = d['stage'];
    final running = d['running'] == true;
    final error = d['error'];
    final code = d['approval_code'];
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(translate('Device'),
            style: const TextStyle(fontWeight: FontWeight.bold)),
        const SizedBox(height: 4),
        if (stage == 'enrolled')
          Text(
              '${translate('Device certificate valid until')} ${_formatDate(d['not_after'])}')
        else if (stage == 'pending') ...[
          if (code != null)
            SelectableText(code.toString(),
                style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 28,
                    fontWeight: FontWeight.bold)),
          Text(translate(
              'Give this code to Helpdesk to approve this device')),
          const SizedBox(height: 6),
          Row(children: [
            if (running)
              const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2))
                  .marginOnly(right: 8),
            OutlinedButton(
                onPressed: _deviceBusy ? null : _cancelDevice,
                child: Text(translate('Cancel'))),
          ]),
        ] else
          Row(children: [
            ElevatedButton(
                onPressed: _deviceBusy ? null : _enrollDevice,
                child: Text(translate('Enroll this device'))),
            if (running || _deviceBusy)
              const SizedBox(
                      width: 16,
                      height: 16,
                      child: CircularProgressIndicator(strokeWidth: 2))
                  .marginOnly(left: 8),
          ]),
        if (error != null && error.toString().isNotEmpty)
          _error(error.toString()).marginOnly(top: 4),
      ],
    );
  }

  Widget _buildOperator(BuildContext context, dynamic op) {
    final signedIn = op is Map<String, dynamic> && op['valid'] == true;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(translate('Operator certificate'),
            style: const TextStyle(fontWeight: FontWeight.bold)),
        const SizedBox(height: 4),
        if (op is Map<String, dynamic>) ...[
          if (signedIn)
            Text('${translate('Signed in as')} ${op['user']}')
          else
            Text(translate('Operator certificate expired')),
          if (op['groups'] is List && (op['groups'] as List).isNotEmpty)
            Text((op['groups'] as List).join(', ')),
          Text(
              '${translate('valid until')} ${_formatDate(op['not_after'])}'),
          const SizedBox(height: 6),
        ],
        Row(children: [
          ElevatedButton(
              onPressed: _operatorBusy ? null : _enrollOperator,
              child: Text(translate(
                  signedIn ? 'Sign in again' : 'Sign in as operator'))),
          if (_operatorBusy)
            const SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2))
                .marginOnly(left: 8),
        ]),
        if (_operatorError.isNotEmpty)
          _error(_operatorError).marginOnly(top: 4),
      ],
    );
  }
}
