import 'package:flutter/material.dart';
import '../services/display_names.dart';

const _panel = Color(0xFF112240);
const _cyan = Color(0xFF00D4FF);
const _green = Color(0xFF00FF88);

// The "Strength" panel on Rule Review: false alarm risk, confidence, target family
// and type, the benign-scan result, every string with its kind, tier,
// threat-intel verdict and benign hits, and the ATT&CK mapping with evidence.
class StrengthPanel extends StatelessWidget {
  final Map<String, dynamic> intel;
  final bool refreshing;
  final VoidCallback onRefresh;

  const StrengthPanel({
    super.key,
    required this.intel,
    required this.refreshing,
    required this.onRefresh,
  });

  static Color levelColor(String? level, {bool goodIsHigh = false}) {
    switch (level) {
      case 'low':
        return goodIsHigh ? Colors.redAccent : _green;
      case 'medium':
        return Colors.amberAccent;
      case 'high':
        return goodIsHigh ? _green : Colors.redAccent;
      default:
        return Colors.white54;
    }
  }

  static Color tierColor(String? tier) => switch (tier) {
        'strong' => _green,
        'medium' => Colors.amberAccent,
        'weak' => Colors.white54,
        _ => Colors.white38,
      };

  static Color verdictColor(String? v) => switch (v) {
        'verified_family' => _green,
        'verified_other_family' => Colors.orangeAccent,
        'malicious_unattributed' => Colors.amberAccent,
        'known_benign' => Colors.redAccent,
        'not_applicable' => Colors.white38,
        _ => Colors.white54,
      };

  @override
  Widget build(BuildContext context) {
    final strings = List<Map<String, dynamic>>.from(
        (intel['strings'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)));
    final mitre = List<Map<String, dynamic>>.from(
        (intel['mitre'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)));
    final observed = List<Map<String, dynamic>>.from(
        (intel['observed'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)));
    final family = Map<String, dynamic>.from(intel['target_family'] ?? {});
    final scan = Map<String, dynamic>.from(intel['benign_scan'] ?? {});

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: _panel,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: Colors.white12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(children: [
            const Icon(Icons.shield_outlined, color: _cyan, size: 18),
            const SizedBox(width: 8),
            const Text('Strength',
                style: TextStyle(
                    color: Colors.white, fontWeight: FontWeight.bold, fontSize: 15)),
            const SizedBox(width: 10),
            if (intel['status'] == 'ti_pending')
              const Text('(threat-intel lookups still running)',
                  style: TextStyle(color: Colors.white38, fontSize: 11)),
            const Spacer(),
            TextButton.icon(
              onPressed: refreshing ? null : onRefresh,
              icon: refreshing
                  ? const SizedBox(
                      width: 12, height: 12,
                      child: CircularProgressIndicator(strokeWidth: 2, color: _cyan))
                  : const Icon(Icons.refresh, size: 16, color: _cyan),
              label: const Text('Refresh threat intel', style: TextStyle(color: _cyan)),
            ),
          ]),
          const SizedBox(height: 8),
          Wrap(spacing: 8, runSpacing: 8, children: [
            // "low (estimated)" until a Kali analysis lab test measures it ("low (tested)")
            _badge('False alarm risk: ${intel['fp_risk_label'] ?? intel['fp_risk'] ?? '?'}',
                levelColor(intel['fp_risk']), intel['fp_risk_reason']),
            _badge('Confidence: ${intel['confidence'] ?? '?'}',
                levelColor(intel['confidence'], goodIsHigh: true),
                intel['confidence_reason'] as String?),
            _badge('Target: ${targetTypeName(intel['target_type'])}', _cyan,
                intel['target_type_reason']),
            if (family['name'] != null)
              _badge('Family: ${family['name']}', Colors.purpleAccent,
                  _familyEvidence(family)),
          ]),
          if (family['conflict'] != null) ...[
            const SizedBox(height: 6),
            Text('⚠ ${family['conflict']}',
                style: const TextStyle(color: Colors.orangeAccent, fontSize: 12)),
          ],
          if (intel['fp_risk_reason'] != null) ...[
            const SizedBox(height: 6),
            Text('${intel['fp_risk_reason']}',
                style: const TextStyle(color: Colors.white54, fontSize: 12)),
          ],
          const SizedBox(height: 8),
          _benignScanLine(scan, intel),
          const SizedBox(height: 14),
          _sectionTitle('Strings'),
          _stringsTable(strings),
          const SizedBox(height: 14),
          _sectionTitle('Detected techniques (evidence is a string in the rule)'),
          if (mitre.isEmpty)
            const Text('None: no string in the rule proves a technique.',
                style: TextStyle(color: Colors.white38, fontSize: 12))
          else
            _mitreTable(mitre),
          if (observed.isNotEmpty) ...[
            const SizedBox(height: 14),
            _sectionTitle('Observed behaviours (only in the artifact; never in the rule\'s meta)'),
            _mitreTable(observed),
          ],
          for (final n in List<String>.from(intel['mitre_notes'] ?? []))
            Text(n, style: const TextStyle(color: Colors.white38, fontSize: 11)),
          ..._suggestions(intel['suggested_iocs']),
          const SizedBox(height: 8),
          Text(_providersLine(intel),
              style: const TextStyle(color: Colors.white24, fontSize: 11)),
        ],
      ),
    );
  }

  // TI_ENRICH (off by default): extra family IOCs from ThreatFox that are NOT
  // in the artifact. Shown only; never added to the rule (edit it to add one).
  List<Widget> _suggestions(dynamic raw) {
    if (raw is! Map || raw['enabled'] != true) return const [];
    final items = List<Map<String, dynamic>>.from(
        (raw['suggestions'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)));
    return [
      const SizedBox(height: 14),
      _sectionTitle('Suggested family IOCs from ${raw['source'] ?? 'threat intel'} '
          '(suggested, not in the artifact)'),
      Text('${raw['note'] ?? ''}',
          style: const TextStyle(color: Colors.white38, fontSize: 11)),
      const SizedBox(height: 4),
      if (items.isEmpty)
        const Text('No suggestions.', style: TextStyle(color: Colors.white38, fontSize: 12))
      else
        ...items.take(20).map((s) => Padding(
              padding: const EdgeInsets.only(bottom: 2),
              child: SelectableText(
                  '${s['value']}  ·  ${s['type'] ?? ''}  ·  ${s['threat_type'] ?? ''}'
                  '${s['first_seen'] != null ? '  ·  first seen ${s['first_seen']}' : ''}',
                  style: const TextStyle(
                      color: Colors.white60, fontFamily: 'monospace', fontSize: 11)),
            )),
    ];
  }

  Widget _sectionTitle(String text) => Padding(
        padding: const EdgeInsets.only(bottom: 6),
        child: Text(text,
            style: const TextStyle(
                color: Colors.white70, fontWeight: FontWeight.bold, fontSize: 13)),
      );

  Widget _badge(String label, Color color, String? tooltip) {
    final chip = Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.1),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: color.withValues(alpha: 0.6)),
      ),
      child: Text(label,
          style: TextStyle(color: color, fontSize: 12, fontWeight: FontWeight.bold)),
    );
    return tooltip == null ? chip : Tooltip(message: tooltip, child: chip);
  }

  String _familyEvidence(Map<String, dynamic> family) {
    final ev = List<Map<String, dynamic>>.from(
        (family['evidence'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)));
    final software = family['attack_software'] as Map?;
    final lines = ev.map((e) => '${e['source']}: ${e['family']} (${e['detail']})').toList();
    if (software != null) {
      lines.add('ATT&CK: ${software['name']} ${software['id']}');
    }
    return lines.isEmpty ? 'no evidence recorded' : lines.join('\n');
  }

  Widget _benignScanLine(Map<String, dynamic> scan, Map<String, dynamic> intel) {
    final corpus = Map<String, dynamic>.from(intel['benign_corpus'] ?? {});
    if (scan['available'] != true) {
      return const Text('Clean-file scan: no collection of clean files on this server',
          style: TextStyle(color: Colors.white38, fontSize: 12));
    }
    final hits = (scan['hits'] as List? ?? []);
    final tightening = scan['tightening'] as Map?;
    final text = StringBuffer(
        'Clean-file scan: ${hits.length} match(es) in ${scan['files_scanned']} clean files'
        ' (collection of ${corpus['files'] ?? '?'})');
    if (tightening != null) {
      text.write('. At generation it matched ${(tightening['first_scan_hits'] as List).length}'
          ' clean file(s); ${tightening['action']}; then '
          '${(tightening['after_hits'] as List).length}.');
    }
    return Text(text.toString(),
        style: TextStyle(
            color: hits.isEmpty ? _green : Colors.redAccent, fontSize: 12));
  }

  Widget _stringsTable(List<Map<String, dynamic>> strings) {
    if (strings.isEmpty) {
      return const Text('No strings analysed yet.',
          style: TextStyle(color: Colors.white38, fontSize: 12));
    }
    return SingleChildScrollView(
      scrollDirection: Axis.horizontal,
      child: DataTable(
        headingRowHeight: 32,
        dataRowMinHeight: 30,
        dataRowMaxHeight: 52,
        columnSpacing: 18,
        headingTextStyle: const TextStyle(
            color: Colors.white54, fontWeight: FontWeight.bold, fontSize: 11),
        dataTextStyle: const TextStyle(color: Colors.white70, fontSize: 12),
        columns: const [
          DataColumn(label: Text('STRING')),
          DataColumn(label: Text('VALUE')),
          DataColumn(label: Text('KIND')),
          DataColumn(label: Text('STRENGTH')),
          DataColumn(label: Text('THREAT INTEL')),
          DataColumn(label: Text('CLEAN FILES'), numeric: true),
        ],
        rows: strings.map((s) {
          final ti = Map<String, dynamic>.from(s['ti'] ?? {});
          final sources = List<Map<String, dynamic>>.from(
              (ti['sources'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)));
          final value = '${s['value']}';
          return DataRow(cells: [
            DataCell(Text('\$${s['id']}',
                style: const TextStyle(fontFamily: 'monospace', fontSize: 11))),
            DataCell(Tooltip(
              message: value,
              child: SizedBox(
                width: 260,
                child: Text(value,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 11)),
              ),
            )),
            DataCell(Text(stringKindName(s['kind']))),
            DataCell(Tooltip(
              message: '${s['tier_reason'] ?? ''}',
              child: Text('${s['tier']}',
                  style: TextStyle(
                      color: tierColor(s['tier']), fontWeight: FontWeight.bold)),
            )),
            DataCell(Tooltip(
              message: [
                ...sources.map((src) =>
                    '${src['provider']}: ${(src['families'] as List? ?? []).join(', ')}'
                    '\n${src['reference'] ?? ''}'),
                ...List<String>.from(ti['notes'] ?? []),
              ].join('\n'),
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                Text(verdictName(ti['verdict']),
                    style: TextStyle(color: verdictColor(ti['verdict']))),
                if (sources.isNotEmpty)
                  Text('  (${sources.map((x) => x['provider']).join(', ')})',
                      style: const TextStyle(color: Colors.white38, fontSize: 11)),
              ]),
            )),
            DataCell(Text('${s['benign_hits'] ?? 0}',
                style: TextStyle(
                    color: (s['benign_hits'] ?? 0) > 0 ? Colors.orangeAccent : Colors.white54))),
          ]);
        }).toList(),
      ),
    );
  }

  Widget _mitreTable(List<Map<String, dynamic>> mitre) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: mitre.map((t) {
        final evidence = (t['evidence'] as List? ?? [])
            .map((e) => e is Map ? '"${e['value']}"' : '"$e"')
            .toSet()
            .join(', ');
        final tactics = (t['tactics'] as List? ?? []).join(', ');
        return Padding(
          padding: const EdgeInsets.only(bottom: 6),
          child: SelectableText.rich(TextSpan(children: [
            TextSpan(
                text: '${t['id']} ${t['name'] ?? ''}',
                style: const TextStyle(
                    color: Colors.purpleAccent, fontWeight: FontWeight.bold, fontSize: 12)),
            if (tactics.isNotEmpty)
              TextSpan(
                  text: '  [$tactics]',
                  style: const TextStyle(color: Colors.white38, fontSize: 11)),
            if (t['in_family_profile'] == true)
              const TextSpan(
                  text: '  ✓ also listed by ATT&CK for this family',
                  style: TextStyle(color: _green, fontSize: 11)),
            TextSpan(
                text: '\n  ← $evidence. ${t['reason'] ?? ''}',
                style: const TextStyle(color: Colors.white54, fontSize: 11)),
          ])),
        );
      }).toList(),
    );
  }

  String _providersLine(Map<String, dynamic> intel) {
    final p = Map<String, dynamic>.from(intel['ti_providers'] ?? {});
    if (p.isEmpty) return '';
    return 'Threat-intel providers: '
        '${p.entries.map((e) => '${e.key} ${e.value}').join(' · ')}';
  }
}
