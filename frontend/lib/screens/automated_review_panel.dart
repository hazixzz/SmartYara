import 'package:flutter/material.dart';
import '../services/display_names.dart';

const _panel = Color(0xFF112240);
const _cyan = Color(0xFF00D4FF);
const _green = Color(0xFF00FF88);

Color statusColor(String? status) => switch (status) {
      'pass' => _green,
      'warn' => Colors.amberAccent,
      'fail' => Colors.redAccent,
      _ => Colors.white54,
    };

IconData statusIcon(String? status) => switch (status) {
      'pass' => Icons.check_circle,
      'warn' => Icons.warning_amber_rounded,
      'fail' => Icons.cancel,
      _ => Icons.info_outline,
    };

// The "Automated review" panel on Rule Review: static validation's result for
// the current version - overall status, calibrated confidence, the two test
// environments (Environment 1: Kali analysis lab, Environment 2: Ubuntu SIEM),
// the checklist rows (expand for details), and each YARA rule in the version
// (e.g. the binary rule and its companion ransom-note rule) with its own checks.
const staticValidationName = 'Static validation';
const kaliLabName = 'Environment 1: Kali analysis lab';
const ubuntuSiemName = 'Environment 2: Ubuntu SIEM (Wazuh)';

// The neutral line shown instead of the lab rows to a user who has no test
// lab (the server sends the text). Information only: not a warning.
Widget noLabNote(String text) => Padding(
      padding: const EdgeInsets.only(top: 8),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Icon(Icons.info_outline, color: Colors.white54, size: 14),
        const SizedBox(width: 6),
        Expanded(
            child: Text(text, style: const TextStyle(color: Colors.white70, fontSize: 12))),
      ]),
    );

class AutomatedReviewPanel extends StatelessWidget {
  final Map<String, dynamic>? validation;
  final String ruleText;
  final bool revalidating;
  final VoidCallback onRevalidate;
  // Phase 3D: test in Environment 1: Kali analysis lab (null = hidden)
  final bool kaliLabTesting;
  final VoidCallback? onKaliLabTest;
  // Phase 3B: deploy to Environment 2: Ubuntu SIEM (Wazuh) (null = hidden;
  // shown for approved rules when the lab can be used)
  final bool siemDeploying;
  final VoidCallback? onSiemDeploy;

  const AutomatedReviewPanel({
    super.key,
    required this.validation,
    required this.ruleText,
    required this.revalidating,
    required this.onRevalidate,
    this.kaliLabTesting = false,
    this.onKaliLabTest,
    this.siemDeploying = false,
    this.onSiemDeploy,
  });

  static List<Map<String, dynamic>> maps(dynamic list) =>
      List<Map<String, dynamic>>.from(
          (list as List? ?? []).map((e) => Map<String, dynamic>.from(e)));

  @override
  Widget build(BuildContext context) {
    final v = validation;
    final report = Map<String, dynamic>.from(v?['report'] ?? {});
    final rows = maps(v?['checklist']);
    final rules = maps(report['rules']);
    final confidence = Map<String, dynamic>.from(report['confidence'] ?? {});
    final stale = v?['stale'] == true;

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
            const Icon(Icons.fact_check_outlined, color: _cyan, size: 18),
            const SizedBox(width: 8),
            const Text('Automated review',
                style: TextStyle(
                    color: Colors.white, fontWeight: FontWeight.bold, fontSize: 15)),
            const SizedBox(width: 10),
            if (v != null) _statusChip(v['status'] as String?),
            const Spacer(),
            if (onKaliLabTest != null)
              TextButton.icon(
                onPressed: (kaliLabTesting || revalidating) ? null : onKaliLabTest,
                icon: kaliLabTesting
                    ? const SizedBox(
                        width: 12, height: 12,
                        child: CircularProgressIndicator(strokeWidth: 2, color: _cyan))
                    : const Icon(Icons.biotech_outlined, size: 16, color: _cyan),
                label: const Text('Test in Kali analysis lab',
                    style: TextStyle(color: _cyan)),
              ),
            if (onSiemDeploy != null)
              TextButton.icon(
                onPressed: (siemDeploying || revalidating) ? null : onSiemDeploy,
                icon: siemDeploying
                    ? const SizedBox(
                        width: 12, height: 12,
                        child: CircularProgressIndicator(strokeWidth: 2, color: _cyan))
                    : const Icon(Icons.shield_outlined, size: 16, color: _cyan),
                label: const Text('Deploy to Ubuntu SIEM', style: TextStyle(color: _cyan)),
              ),
            TextButton.icon(
              onPressed: revalidating ? null : onRevalidate,
              icon: revalidating
                  ? const SizedBox(
                      width: 12, height: 12,
                      child: CircularProgressIndicator(strokeWidth: 2, color: _cyan))
                  : const Icon(Icons.replay, size: 16, color: _cyan),
              label: const Text('Re-validate', style: TextStyle(color: _cyan)),
            ),
          ]),
          if (v == null)
            const Padding(
              padding: EdgeInsets.only(top: 8),
              child: Text('Not validated yet. Press Re-validate.',
                  style: TextStyle(color: Colors.white54, fontSize: 12)),
            )
          else ...[
            Text(
                '$staticValidationName on version ${v['version']}, '
                '${v['created'] ?? ''} UTC'
                '${v['created_by'] != null ? ' by ${v['created_by']}' : ''}',
                style: const TextStyle(color: Colors.white38, fontSize: 11)),
            if (stale)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text(
                    'The rule changed after this validation: re-validate before approving.',
                    style: TextStyle(color: Colors.orangeAccent.shade100, fontSize: 12)),
              ),
            const SizedBox(height: 10),
            _confidenceLine(confidence),
            const SizedBox(height: 10),
            _environmentLine(staticValidationName, v['status'] as String?,
                'inside SmartYARA: compile, style checks, strength, clean files, threat intel'),
            // The server decides per lab what this user sees (lab_view): a lab
            // the user can't use and that has no result is left out.
            if (v['kali_lab'] != null) ...[
              const SizedBox(height: 6),
              _kaliLabBox(Map<String, dynamic>.from(v['kali_lab']), _labName(v, 'kali_lab'),
                  _labUser(v)),
            ] else if (_labShown(v, 'kali_lab'))
              _environmentLine(_labName(v, 'kali_lab'), null, _kaliLabReason(rows)),
            if (v['ubuntu_siem'] != null) ...[
              const SizedBox(height: 6),
              _siemBox(Map<String, dynamic>.from(v['ubuntu_siem']), _labName(v, 'ubuntu_siem'),
                  _labUser(v)),
            ] else if (_labShown(v, 'ubuntu_siem'))
              _environmentLine(_labName(v, 'ubuntu_siem'), null, _rowReason(rows, 'ubuntu_siem')),
            if (v['lab_view']?['note'] != null) noLabNote('${v['lab_view']['note']}'),
            const SizedBox(height: 10),
            ...rows.map(_row),
            if (rules.length > 1) ...[
              const SizedBox(height: 14),
              _RuleTabs(rules: rules, ruleText: ruleText),
            ],
          ],
        ],
      ),
    );
  }

  Widget _statusChip(String? status) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
        decoration: BoxDecoration(
          color: statusColor(status).withValues(alpha: 0.12),
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: statusColor(status).withValues(alpha: 0.6)),
        ),
        child: Text((status ?? '?').toUpperCase(),
            style: TextStyle(
                color: statusColor(status), fontSize: 11, fontWeight: FontWeight.bold)),
      );

  // One line per validation step: name, status (null = not run) and a note.
  Widget _environmentLine(String name, String? status, String note) => Padding(
        padding: const EdgeInsets.only(top: 4),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Icon(status == null ? Icons.radio_button_unchecked : statusIcon(status),
              color: statusColor(status), size: 14),
          const SizedBox(width: 6),
          Expanded(
            child: Text.rich(TextSpan(children: [
              TextSpan(
                  text: name,
                  style: const TextStyle(
                      color: Colors.white, fontSize: 12, fontWeight: FontWeight.bold)),
              if (status != null)
                TextSpan(
                    text: '  ${status.toUpperCase()}',
                    style: TextStyle(
                        color: statusColor(status), fontSize: 11, fontWeight: FontWeight.bold)),
              TextSpan(
                  text: ' — $note',
                  style: const TextStyle(color: Colors.white54, fontSize: 11)),
            ])),
          ),
        ]),
      );

  // lab_view from the server (null from an older server: show as before).
  static Map<String, dynamic> _lab(Map<String, dynamic> v, String id) =>
      Map<String, dynamic>.from(v['lab_view']?[id] ?? {});
  static bool _labShown(Map<String, dynamic> v, String id) => _lab(v, id)['shown'] ?? true;
  static bool _labUser(Map<String, dynamic> v) => v['lab_view']?['lab_user'] ?? true;
  static String _labName(Map<String, dynamic> v, String id) =>
      _lab(v, id)['name'] ?? (id == 'kali_lab' ? kaliLabName : ubuntuSiemName);

  // Why Environment 1 has no result: the checklist row says it (not run yet,
  // or not available on this server).
  static String _kaliLabReason(List<Map<String, dynamic>> rows) => _rowReason(rows, 'kali_lab');

  static String _rowReason(List<Map<String, dynamic>> rows, String id) {
    final row = rows.where((r) => r['id'] == id);
    return row.isEmpty ? 'not run yet' : '${row.first['reason'] ?? 'not run yet'}';
  }

  // The latest Environment 2 (Ubuntu SIEM (Wazuh)) test of this exact rule
  // text: one line per harmless file dropped into the monitored folder.
  Widget _siemBox(Map<String, dynamic> d, String name, bool labUser) {
    final status = d['status'] as String?;
    final files = maps(d['files']);
    String kind(dynamic k) => '$k'.replaceAll('_', '-');
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: Colors.black26,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: statusColor(status).withValues(alpha: 0.4)),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          Icon(statusIcon(status), color: statusColor(status), size: 16),
          const SizedBox(width: 6),
          Expanded(
            child: Text(
                labUser
                    ? '$name — Wazuh alerts (level 12, group yara)'
                    : '$name — alerts raised by harmless test files',
                style: const TextStyle(
                    color: Colors.white, fontSize: 12, fontWeight: FontWeight.bold)),
          ),
          const SizedBox(width: 8),
          Text('${d['created'] ?? ''} UTC',
              style: const TextStyle(color: Colors.white38, fontSize: 11)),
        ]),
        const SizedBox(height: 6),
        ...files.map((f) {
          final alerted = f['alerted'] == true;
          final bad = f['agree'] == false ||
              (f['expect_alert'] == false && alerted);
          return Padding(
            padding: const EdgeInsets.only(bottom: 2),
            child: Text.rich(TextSpan(children: [
              TextSpan(
                  text: '${kind(f['kind'])}${f['family'] != null ? ' (${f['family']})' : ''}: ',
                  style: const TextStyle(color: Colors.white54, fontSize: 11)),
              TextSpan(
                  text: alerted
                      ? 'alert${f['latency_s'] != null ? ' after ${f['latency_s']} s' : ''}'
                      : 'no alert',
                  style: TextStyle(
                      color: bad ? Colors.redAccent : Colors.white, fontSize: 11)),
              TextSpan(
                  text: '  ·  direct yara scan: '
                      '${f['direct_match'] == true ? 'match' : 'no match'}'
                      '${f['agree'] == true ? ' (agrees)' : ' (DISAGREES)'}',
                  style: const TextStyle(color: Colors.white38, fontSize: 11)),
            ])),
          );
        }),
        const SizedBox(height: 4),
        Text('${d['reason'] ?? ''}',
            style: TextStyle(color: statusColor(status).withValues(alpha: 0.85), fontSize: 11)),
      ]),
    );
  }

  // The latest Environment 1 (Kali analysis lab) test of this exact rule text,
  // on the labelled dataset.
  Widget _kaliLabBox(Map<String, dynamic> d, String name, bool labUser) {
    final m = Map<String, dynamic>.from(d['metrics'] ?? {});
    String pct(dynamic x) => x == null ? '-' : '${((x as num) * 100).round()}%';
    String rate(dynamic x) => x == null ? '-' : '${((x as num) * 100).toStringAsFixed(2)}%';
    final conf = d['confirmed_only'] == null
        ? null
        : Map<String, dynamic>.from(d['confirmed_only']);
    final status = d['status'] as String?;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: Colors.black26,
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: statusColor(status).withValues(alpha: 0.4)),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          Icon(statusIcon(status), color: statusColor(status), size: 16),
          const SizedBox(width: 6),
          Expanded(
            child: Text(
                '$name — ${labUser ? 'labelled dataset' : 'labelled malware samples'}: '
                '${d['dataset_family'] ?? d['family'] ?? 'no family'}',
                style: const TextStyle(
                    color: Colors.white, fontSize: 12, fontWeight: FontWeight.bold)),
          ),
          const SizedBox(width: 8),
          Text('${d['created'] ?? ''} UTC',
              style: const TextStyle(color: Colors.white38, fontSize: 11)),
        ]),
        const SizedBox(height: 6),
        if (m.isNotEmpty)
          Wrap(spacing: 14, runSpacing: 4, children: [
            _metric('Recall', '${pct(m['recall'])} (${m['tp']}/${m['n_positive']})'),
            _metric('Precision', pct(m['precision'])),
            _metric('FP clean', '${m['fp_clean']} of ${m['n_clean']}'),
            _metric('FPR clean', rate(m['fpr_clean'])),
            _metric('FP other families', '${m['fp_other']} of ${m['n_other']}'),
            _metric('FPR other', rate(m['fpr_other'])),
            if (conf != null && conf['recall'] != null)
              _metric('Recall (label-confirmed)',
                  '${pct(conf['recall'])} (${conf['tp']}/${conf['n_positive']})'),
          ]),
        const SizedBox(height: 4),
        Text('${d['reason'] ?? ''}',
            style: TextStyle(color: statusColor(status).withValues(alpha: 0.85), fontSize: 11)),
      ]),
    );
  }

  Widget _metric(String label, String value) => Text.rich(TextSpan(children: [
        TextSpan(text: '$label: ', style: const TextStyle(color: Colors.white54, fontSize: 11)),
        TextSpan(text: value, style: const TextStyle(color: Colors.white, fontSize: 11)),
      ]));

  Widget _confidenceLine(Map<String, dynamic> c) {
    final level = c['level'] as String?;
    final color = switch (level) {
      'high' => _green,
      'medium' => Colors.amberAccent,
      'low' => Colors.redAccent,
      _ => Colors.white54,
    };
    return Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Text('Confidence: ${level ?? '?'}',
          style: TextStyle(color: color, fontWeight: FontWeight.bold, fontSize: 12)),
      const SizedBox(width: 8),
      Expanded(
          child: Text('${c['reason'] ?? ''}',
              style: const TextStyle(color: Colors.white54, fontSize: 12))),
    ]);
  }

  Widget _row(Map<String, dynamic> r) {
    final details = maps(r['details']);
    return Theme(
      data: ThemeData.dark().copyWith(dividerColor: Colors.transparent),
      child: ExpansionTile(
        dense: true,
        tilePadding: EdgeInsets.zero,
        childrenPadding: const EdgeInsets.only(left: 28, bottom: 8),
        leading: Icon(statusIcon(r['status']), color: statusColor(r['status']), size: 18),
        title: Text('${r['label']}',
            style: const TextStyle(color: Colors.white, fontSize: 13)),
        subtitle: Text('${r['reason'] ?? ''}',
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(color: statusColor(r['status']).withValues(alpha: 0.8),
                fontSize: 11)),
        children: [
          if (details.isEmpty)
            Align(
              alignment: Alignment.centerLeft,
              child: Text('${r['reason'] ?? ''}',
                  style: const TextStyle(color: Colors.white54, fontSize: 11)),
            ),
          ...details.map((d) => Padding(
                padding: const EdgeInsets.only(bottom: 4),
                child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Icon(statusIcon(d['status']), color: statusColor(d['status']), size: 13),
                  const SizedBox(width: 6),
                  Expanded(
                    child: SelectableText('${d['check']}: ${d['reason']}',
                        style: const TextStyle(color: Colors.white60, fontSize: 11)),
                  ),
                ]),
              )),
        ],
      ),
    );
  }
}

// One tab per YARA rule in the version (main rule, companion ransom-note
// rule), each with its text and its own checks.
class _RuleTabs extends StatelessWidget {
  final List<Map<String, dynamic>> rules;
  final String ruleText;

  const _RuleTabs({required this.rules, required this.ruleText});

  // The text of one rule in the version: from its "rule" line to the next one.
  String _textOf(String name) {
    final starts = RegExp(r'(^|\n)[ \t]*rule\s+(\w+)').allMatches(ruleText).toList();
    final i = starts.indexWhere((m) => m.group(2) == name);
    if (i == -1) return '';
    final end = i + 1 < starts.length ? starts[i + 1].start : ruleText.length;
    return ruleText.substring(starts[i].start, end).trim();
  }

  @override
  Widget build(BuildContext context) {
    return DefaultTabController(
      length: rules.length,
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        TabBar(
          isScrollable: true,
          labelColor: _cyan,
          unselectedLabelColor: Colors.white54,
          indicatorColor: _cyan,
          tabs: rules
              .map((r) => Tab(
                    child: Row(mainAxisSize: MainAxisSize.min, children: [
                      Icon(statusIcon(r['status']), color: statusColor(r['status']), size: 14),
                      const SizedBox(width: 6),
                      Text(r['label'] == 'note'
                          ? 'Ransom-note rule'
                          : r['label'] == 'main' ? 'Main rule' : '${r['name']}'),
                    ]),
                  ))
              .toList(),
        ),
        SizedBox(
          height: 360,
          child: TabBarView(
            children: rules.map((r) {
              final checks = AutomatedReviewPanel.maps(r['checks']);
              return SingleChildScrollView(
                padding: const EdgeInsets.only(top: 10),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text('${r['name']}  ·  target ${targetTypeName(r['target_type'])}  ·  '
                      'confidence ${r['confidence'] ?? '?'}',
                      style: const TextStyle(color: Colors.white70, fontSize: 12)),
                  const SizedBox(height: 6),
                  ...checks.map((c) => Padding(
                        padding: const EdgeInsets.only(bottom: 4),
                        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                          Icon(statusIcon(c['status']), color: statusColor(c['status']),
                              size: 14),
                          const SizedBox(width: 6),
                          Expanded(
                            child: Text('${c['name']}: ${c['reason']}',
                                style: const TextStyle(color: Colors.white60, fontSize: 11)),
                          ),
                        ]),
                      )),
                  const SizedBox(height: 8),
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.all(10),
                    color: Colors.black26,
                    child: SelectableText(_textOf('${r['name']}'),
                        style: const TextStyle(
                            color: Colors.white70, fontFamily: 'monospace', fontSize: 11)),
                  ),
                ]),
              );
            }).toList(),
          ),
        ),
      ]),
    );
  }
}
