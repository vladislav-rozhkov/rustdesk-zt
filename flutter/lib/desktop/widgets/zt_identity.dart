import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:get/get.dart';

import '../../common.dart';
import '../../models/server_model.dart';

/// 64 lowercase hex digits in groups of 4.
String formatZtFingerprint(String fingerprint) {
  final groups = <String>[];
  for (var i = 0; i < fingerprint.length; i += 4) {
    groups.add(fingerprint.substring(
        i, i + 4 > fingerprint.length ? fingerprint.length : i + 4));
  }
  return groups.join(' ');
}

/// Accept button label for a zero trust session: names the prompt it will raise.
String ztAcceptText(Client client) {
  if (client.zt?.confirmPresence == true) {
    return isMacOS ? 'Accept with Touch ID' : 'Accept with Windows Hello';
  }
  return 'Accept';
}

/// Verified identity, Device certificate and warnings of a zero trust session in the CM.
Widget buildZtIdentity(BuildContext context, Client client) {
  final zt = client.zt;
  if (zt == null) return const SizedBox.shrink();
  return _ZtIdentityScroll(zt: zt, client: client);
}

/// Scrolls inside whatever height the CM card leaves it.
class _ZtIdentityScroll extends StatefulWidget {
  final ZtIdentity zt;
  final Client client;

  const _ZtIdentityScroll({required this.zt, required this.client});

  @override
  State<_ZtIdentityScroll> createState() => _ZtIdentityScrollState();
}

class _ZtIdentityScrollState extends State<_ZtIdentityScroll> {
  final _controller = ScrollController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scrollbar(
      controller: _controller,
      thumbVisibility: true,
      child: SingleChildScrollView(
          controller: _controller,
          child: _ZtIdentityPanel(zt: widget.zt, client: widget.client)),
    );
  }
}

class _ZtIdentityPanel extends StatelessWidget {
  final ZtIdentity zt;
  final Client client;

  const _ZtIdentityPanel({required this.zt, required this.client});

  @override
  Widget build(BuildContext context) {
    final muted = Theme.of(context).textTheme.bodySmall?.color;
    return Container(
      width: double.infinity,
      margin: const EdgeInsets.symmetric(horizontal: 5.0),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (zt.unreliableClock)
            _banner(translate(
                'Assistee clock unreliable — certificate dates not checked')),
          if (zt.changePending) _banner(translate('Access change pending')),
          if (zt.bundleExpired) _banner(translate('Policy bundle expired')),
          Wrap(
            spacing: 6,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(translate('Verified identity'),
                  style: TextStyle(fontSize: 11, color: muted)),
              if (zt.lab) _badge(translate('Lab'), Colors.orange),
              if (zt.unregistered)
                Tooltip(
                  message: translate(
                      'No Identity snapshot for this operator on this Device yet'),
                  child: _badge(translate('Unregistered'), Colors.red),
                ),
            ],
          ),
          SelectableText(zt.user,
              style:
                  const TextStyle(fontSize: 15, fontWeight: FontWeight.bold)),
          if (zt.groups.isNotEmpty)
            Wrap(
              spacing: 4,
              runSpacing: 2,
              children: zt.groups
                  .map((g) => _badge(g, Colors.blueGrey, filled: false))
                  .toList(),
            ),
          const SizedBox(height: 6),
          _field(context, translate('Device certificate'), zt.deviceSubject),
          _field(context, translate('Assistant'), zt.deviceId),
          _field(context, translate('Fingerprint'),
              formatZtFingerprint(zt.deviceFingerprint),
              copy: zt.deviceFingerprint, mono: true),
        ],
      ),
    );
  }

  Widget _banner(String text) => Container(
        width: double.infinity,
        margin: const EdgeInsets.only(bottom: 4),
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
        decoration: BoxDecoration(
          color: Colors.amber.shade100,
          border: Border.all(color: Colors.amber.shade700),
          borderRadius: BorderRadius.circular(4),
        ),
        child: Text(text,
            style: TextStyle(fontSize: 12, color: Colors.amber.shade900)),
      );

  Widget _badge(String text, Color color, {bool filled = true}) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
        decoration: BoxDecoration(
          color: filled ? color : null,
          border: Border.all(color: color),
          borderRadius: BorderRadius.circular(10),
        ),
        child: Text(text,
            style: TextStyle(
                fontSize: 11, color: filled ? Colors.white : color)),
      );

  Widget _field(BuildContext context, String label, String value,
      {String? copy, bool mono = false}) {
    final muted = Theme.of(context).textTheme.bodySmall?.color;
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(label, style: TextStyle(fontSize: 11, color: muted)),
              SelectableText(value,
                  style: TextStyle(
                      fontSize: 12, fontFamily: mono ? 'monospace' : null)),
            ],
          ),
        ),
        if (copy != null)
          IconButton(
            tooltip: translate('Copy'),
            iconSize: 16,
            padding: EdgeInsets.zero,
            constraints: const BoxConstraints(),
            icon: const Icon(Icons.copy),
            onPressed: () {
              Clipboard.setData(ClipboardData(text: copy));
              showToast(translate('Copied'));
            },
          ),
      ],
    ).marginOnly(bottom: 4);
  }
}
