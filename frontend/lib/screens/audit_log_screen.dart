import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:intl/intl.dart';
import '../services/api_service.dart';

const _bg = Color(0xFF0D1B2A);
const _panel = Color(0xFF112240);
const _cyan = Color(0xFF00D4FF);
const _green = Color(0xFF00FF88);
const _pageSize = 50;

// Admin only: the append-only audit log, with filters, paging and a check
// of the hash chain ("Verify integrity").
class AuditLogScreen extends StatefulWidget {
  const AuditLogScreen({super.key});
  @override
  State<AuditLogScreen> createState() => _AuditLogScreenState();
}

class _AuditLogScreenState extends State<AuditLogScreen> {
  final _user = TextEditingController();
  String? _action;
  DateTimeRange? _dates;
  int _offset = 0;

  List<dynamic> _items = [];
  List<String> _actions = [];
  int _total = 0;
  bool _loading = true;
  bool _verifying = false;
  String? _error;

  static final _apiDate = DateFormat('yyyy-MM-dd');
  static final _shortDate = DateFormat('d MMM yyyy');

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _user.dispose();
    super.dispose();
  }

  Future<void> _load({int offset = 0}) async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final r = await ApiService.adminGetAuditLogs(
        user: _user.text.trim(),
        action: _action,
        dateFrom: _dates == null ? null : _apiDate.format(_dates!.start),
        dateTo: _dates == null ? null : _apiDate.format(_dates!.end),
        limit: _pageSize,
        offset: offset,
      );
      if (!mounted) return;
      setState(() {
        _items = r['items'] ?? [];
        _actions = List<String>.from(r['actions'] ?? []);
        _total = r['total'] ?? 0;
        _offset = offset;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = '$e';
        _loading = false;
      });
    }
  }

  Future<void> _pickDates() async {
    final now = DateTime.now();
    final picked = await showDateRangePicker(
      context: context,
      firstDate: DateTime(2020),
      lastDate: DateTime(now.year, now.month, now.day),
      initialDateRange: _dates,
    );
    if (picked != null) {
      setState(() => _dates = picked);
      _load();
    }
  }

  Future<void> _verify() async {
    setState(() => _verifying = true);
    try {
      final r = await ApiService.adminVerifyAuditLogs();
      if (!mounted) return;
      final ok = r['ok'] == true;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: _panel,
          title: Row(children: [
            Icon(ok ? Icons.verified_user : Icons.gpp_bad,
                color: ok ? _green : Colors.redAccent),
            const SizedBox(width: 8),
            Text(ok ? 'Audit log intact' : 'Audit log tampered'),
          ]),
          content: Text(
            ok
                ? 'All ${r['checked']} rows match their hashes and each row links '
                    'to the one before it.\n\nLast row: #${r['last_id'] ?? '-'}\n'
                    'Last hash: ${r['last_hash']}'
                : 'Checked ${r['checked']} rows. The first broken row is '
                    '#${r['first_broken_id']}.\n\n${r['reason']}',
            style: const TextStyle(fontSize: 13),
          ),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
          ],
        ),
      );
      _load(offset: _offset);   // the check itself is logged
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(
            content: Text('$e'), backgroundColor: Colors.red.shade700));
      }
    } finally {
      if (mounted) setState(() => _verifying = false);
    }
  }

  void _showRow(Map<String, dynamic> row) {
    const encoder = JsonEncoder.withIndent('  ');
    showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: Text('#${row['id']} ${row['action']}'),
        content: SizedBox(
          width: 560,
          child: SingleChildScrollView(
            child: SelectableText(
              'Time (UTC): ${row['ts']}\n'
              'User: ${row['username'] ?? '-'} (id ${row['user_id'] ?? '-'})\n'
              'Target: ${row['target_type'] ?? '-'} ${row['target_id'] ?? ''}\n'
              'IP: ${row['ip'] ?? '-'}\n\n'
              'Details:\n${row['details'] == null ? '-' : encoder.convert(row['details'])}\n\n'
              'prev_hash: ${row['prev_hash']}\n'
              'hash:      ${row['hash']}',
              style: const TextStyle(
                  fontFamily: 'monospace', fontSize: 12, height: 1.5),
            ),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: _bg,
      appBar: AppBar(
        backgroundColor: _panel,
        title: const Text('Audit Log', style: TextStyle(color: Colors.white)),
        iconTheme: const IconThemeData(color: Colors.white),
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: ElevatedButton.icon(
              onPressed: _verifying ? null : _verify,
              icon: _verifying
                  ? const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2, color: _bg))
                  : const Icon(Icons.verified_user, size: 16),
              label: const Text('Verify integrity'),
              style: ElevatedButton.styleFrom(
                  backgroundColor: _green, foregroundColor: _bg),
            ),
          ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            _buildFilters(),
            const SizedBox(height: 12),
            _buildPager(),
            const SizedBox(height: 8),
            Expanded(child: _buildTable()),
          ],
        ),
      ),
    );
  }

  Widget _buildFilters() {
    return Wrap(
      spacing: 12,
      runSpacing: 12,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        SizedBox(
          width: 220,
          child: TextField(
            controller: _user,
            onSubmitted: (_) => _load(),
            style: const TextStyle(color: Colors.white, fontSize: 14),
            decoration: InputDecoration(
              isDense: true,
              prefixIcon: const Icon(Icons.person, color: Colors.white38),
              hintText: 'Username (exact)',
              hintStyle: const TextStyle(color: Colors.white38),
              filled: true,
              fillColor: _panel,
              border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(8),
                  borderSide: BorderSide.none),
            ),
          ),
        ),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12),
          decoration: BoxDecoration(
              color: _panel, borderRadius: BorderRadius.circular(8)),
          child: DropdownButtonHideUnderline(
            child: DropdownButton<String?>(
              value: _actions.contains(_action) ? _action : null,
              dropdownColor: _panel,
              style: const TextStyle(color: Colors.white, fontSize: 14),
              items: [
                const DropdownMenuItem<String?>(
                    value: null, child: Text('All actions')),
                ..._actions.map((a) =>
                    DropdownMenuItem<String?>(value: a, child: Text(a))),
              ],
              onChanged: (v) {
                setState(() => _action = v);
                _load();
              },
            ),
          ),
        ),
        OutlinedButton.icon(
          onPressed: _pickDates,
          icon: const Icon(Icons.date_range, size: 16),
          label: Text(_dates == null
              ? 'Any date'
              : '${_shortDate.format(_dates!.start)} – ${_shortDate.format(_dates!.end)}'),
          style: OutlinedButton.styleFrom(
            foregroundColor: _cyan,
            side: BorderSide(color: _cyan.withValues(alpha: 0.4)),
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 14),
          ),
        ),
        TextButton.icon(
          onPressed: () => _load(),
          icon: const Icon(Icons.search, size: 16, color: _cyan),
          label: const Text('Apply', style: TextStyle(color: _cyan)),
        ),
        if (_user.text.isNotEmpty || _action != null || _dates != null)
          TextButton.icon(
            onPressed: () {
              _user.clear();
              setState(() {
                _action = null;
                _dates = null;
              });
              _load();
            },
            icon: const Icon(Icons.clear, size: 16, color: Colors.white54),
            label: const Text('Clear filters',
                style: TextStyle(color: Colors.white54)),
          ),
      ],
    );
  }

  Widget _buildPager() {
    final from = _total == 0 ? 0 : _offset + 1;
    final to = (_offset + _items.length).clamp(0, _total);
    return Row(children: [
      Text(_loading ? 'Loading…' : '$from–$to of $_total entries (newest first)',
          style: const TextStyle(color: Colors.white54, fontSize: 13)),
      const Spacer(),
      IconButton(
        tooltip: 'Newer',
        icon: const Icon(Icons.chevron_left, color: Colors.white54),
        onPressed: _loading || _offset == 0
            ? null
            : () => _load(offset: (_offset - _pageSize).clamp(0, _total)),
      ),
      IconButton(
        tooltip: 'Older',
        icon: const Icon(Icons.chevron_right, color: Colors.white54),
        onPressed: _loading || _offset + _pageSize >= _total
            ? null
            : () => _load(offset: _offset + _pageSize),
      ),
    ]);
  }

  Widget _buildTable() {
    if (_loading) {
      return const Center(child: CircularProgressIndicator(color: _cyan));
    }
    if (_error != null) {
      return Center(
          child: Text(_error!, style: const TextStyle(color: Colors.redAccent)));
    }
    if (_items.isEmpty) {
      return const Center(
          child: Text('No audit entries match these filters',
              style: TextStyle(color: Colors.white38, fontSize: 16)));
    }
    return Container(
      decoration: BoxDecoration(
        color: _panel,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: Colors.white12),
      ),
      child: SingleChildScrollView(
        child: SizedBox(
          width: double.infinity,
          child: DataTable(
            showCheckboxColumn: false,
            headingTextStyle: const TextStyle(
                color: Colors.white54, fontWeight: FontWeight.bold, fontSize: 12),
            dataTextStyle: const TextStyle(color: Colors.white70, fontSize: 12),
            columns: const [
              DataColumn(label: Text('#'), numeric: true),
              DataColumn(label: Text('TIME (UTC)')),
              DataColumn(label: Text('USER')),
              DataColumn(label: Text('ACTION')),
              DataColumn(label: Text('TARGET')),
              DataColumn(label: Text('IP')),
              DataColumn(label: Text('DETAILS')),
            ],
            rows: _items.map((raw) {
              final row = Map<String, dynamic>.from(raw);
              final details = row['details'] == null ? '' : jsonEncode(row['details']);
              return DataRow(
                onSelectChanged: (_) => _showRow(row),
                cells: [
                  DataCell(Text('${row['id']}')),
                  DataCell(Text(row['ts'] ?? '')),
                  DataCell(Text(row['username'] ?? '-')),
                  DataCell(Text(row['action'] ?? '',
                      style: TextStyle(
                          color: _actionColor(row['action'] ?? ''),
                          fontWeight: FontWeight.w600))),
                  DataCell(Text(row['target_type'] == null
                      ? '-'
                      : '${row['target_type']} ${row['target_id']}')),
                  DataCell(Text(row['ip'] ?? '-')),
                  DataCell(SizedBox(
                    width: 280,
                    child: Text(details,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontFamily: 'monospace', fontSize: 11)),
                  )),
                ],
              );
            }).toList(),
          ),
        ),
      ),
    );
  }

  Color _actionColor(String action) {
    if (action.contains('failed') || action.contains('locked') ||
        action.contains('rejected') || action == 'rate_limited' ||
        action == 'injection_suspected') {
      return Colors.redAccent;
    }
    if (action.startsWith('admin')) return Colors.amberAccent;
    if (action == 'rule_approve' || action == 'rule_export') return _green;
    return Colors.white70;
  }
}
