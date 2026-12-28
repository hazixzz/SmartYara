import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../services/api_service.dart';
import '../services/display_names.dart';
import '../services/file_download.dart';
import 'automated_review_panel.dart';
import 'strength_panel.dart';

const _bg = Color(0xFF0D1B2A);
const _panel = Color(0xFF112240);
const _cyan = Color(0xFF00D4FF);
const _green = Color(0xFF00FF88);
const _minJustification = 10;   // the server checks the same length

class RuleReviewScreen extends StatefulWidget {
  final int artifactId;
  final String filename;
  // Kept for callers; the screen always loads the saved rule from the server
  final Map<String, dynamic>? uploadResult;

  const RuleReviewScreen({
    super.key,
    required this.artifactId,
    required this.filename,
    this.uploadResult,
  });

  @override
  State<RuleReviewScreen> createState() => _RuleReviewScreenState();
}

class _RuleReviewScreenState extends State<RuleReviewScreen> {
  Map<String, dynamic>? _rule;
  Map<String, dynamic> _artifact = {};
  List<Map<String, dynamic>> _indicators = [];
  // static validation result for the current version (GET /rules/{id}/validation)
  Map<String, dynamic>? _validation;
  bool _revalidating = false;
  bool _reviewed = false;   // "I reviewed the automated results"
  final Map<String, TextEditingController> _justifications = {};
  bool _loading = true;
  String? _loadError;

  final _editor = TextEditingController();
  final _note = TextEditingController();
  String _savedText = '';
  String? _compileError;   // YARA error from the last failed save
  bool _saving = false;
  bool _approving = false;
  bool _exporting = false;
  Map<String, dynamic>? _intel;   // strength analysis (GET /rules/{id}/intel)
  bool _refreshingIntel = false;
  bool _kaliLabTesting = false;
  bool _labCanUse = false;   // only hides the button; the server enforces it
  bool _siemDeploying = false;
  bool _siemCanUse = false;  // Environment 2; likewise only hides the button

  bool get _dirty => _editor.text != _savedText;
  bool get _isValid => _rule?['is_valid'] == 1 || _rule?['is_valid'] == true;
  bool get _approved => _rule?['status'] == 'approved';
  int get _ruleId => _rule!['id'] as int;

  List<Map<String, dynamic>> get _rows => AutomatedReviewPanel.maps(_validation?['checklist']);
  List<Map<String, dynamic>> get _warnRows =>
      _rows.where((r) => r['status'] == 'warn').toList();
  bool get _hasFail => _rows.any((r) => r['status'] == 'fail');
  bool get _validationUsable => _validation != null && _validation!['stale'] != true;
  bool get _allJustified => _warnRows.every(
      (r) => (_justifications[r['id']]?.text.trim().length ?? 0) >= _minJustification);

  @override
  void initState() {
    super.initState();
    _editor.addListener(() => setState(() {}));
    _fetchRule();
    _checkLab();
  }

  Future<void> _checkLab() async {
    final access = await ApiService.labAccess();
    if (!mounted) return;
    setState(() {
      _labCanUse = access['kali'] == true;
      _siemCanUse = access['siem'] == true;
    });
    // the check may have found a lab unavailable, which the checklist shows
    if (!_labCanUse || !_siemCanUse) _loadValidation();
  }

  @override
  void dispose() {
    _editor.dispose();
    _note.dispose();
    for (final c in _justifications.values) {
      c.dispose();
    }
    super.dispose();
  }

  TextEditingController _justification(String rowId) =>
      _justifications.putIfAbsent(rowId, () {
        final c = TextEditingController();
        c.addListener(() => setState(() {}));
        return c;
      });

  Future<void> _fetchRule() async {
    try {
      final d = await ApiService.getArtifactRule(widget.artifactId);
      if (!mounted) return;
      setState(() {
        _artifact = Map<String, dynamic>.from(d['artifact'] ?? {});
        _indicators = List<Map<String, dynamic>>.from(d['indicators'] ?? []);
        _validation = d['validation'] == null
            ? null
            : Map<String, dynamic>.from(d['validation']);
        _applyRule(Map<String, dynamic>.from(d['rule']));
        _loading = false;
      });
      _loadIntel();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loadError = e.toString();
        _loading = false;
      });
    }
  }

  Future<void> _loadIntel() async {
    if (_rule == null) return;
    try {
      final intel = await ApiService.getRuleIntel(_ruleId);
      if (mounted) setState(() => _intel = intel);
    } catch (_) {
      // the rule is still usable without its strength analysis
    }
  }

  Future<void> _refreshIntel() async {
    setState(() => _refreshingIntel = true);
    try {
      final intel = await ApiService.refreshRuleIntel(_ruleId);
      if (!mounted) return;
      setState(() => _intel = intel);
      _snack('Threat intel refreshed');
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    } finally {
      if (mounted) setState(() => _refreshingIntel = false);
    }
  }

  Future<void> _loadValidation() async {
    if (_rule == null) return;
    try {
      final v = await ApiService.getRuleValidation(_ruleId);
      if (mounted) setState(() => _validation = v);
    } catch (_) {
      // the rule is still shown; Re-validate can fetch it again
    }
  }

  Future<void> _revalidate() async {
    setState(() => _revalidating = true);
    try {
      final v = await ApiService.validateRule(_ruleId);
      if (!mounted) return;
      setState(() {
        _validation = v;
        _reviewed = false;   // new results: review them again
      });
      _snack('Validation ${'${v['status']}'.toUpperCase()}');
      _loadIntel();
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    } finally {
      if (mounted) setState(() => _revalidating = false);
    }
  }

  // Scans the saved rule in Environment 1: Kali analysis lab against the
  // labelled dataset; the server then re-runs static validation (new checklist
  // row and confidence).
  Future<void> _testInKaliLab() async {
    setState(() => _kaliLabTesting = true);
    try {
      final v = await ApiService.validateRuleInKaliLab(_ruleId);
      if (!mounted) return;
      setState(() {
        _validation = v;
        _reviewed = false;   // new results: review them again
      });
      final d = v['kali_lab'] as Map<String, dynamic>?;
      _snack('Kali analysis lab ${'${d?['status'] ?? '?'}'.toUpperCase()}: ${d?['reason'] ?? ''}',
          error: d?['status'] == 'fail');
      _loadIntel();
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    } finally {
      if (mounted) setState(() => _kaliLabTesting = false);
    }
  }

  // Environment 2: Ubuntu SIEM (Wazuh): deploys the approved rule to the
  // Wazuh manager and tests it with harmless files; the server then re-runs
  // static validation (checklist row and confidence).
  Future<void> _deployToSiem() async {
    setState(() => _siemDeploying = true);
    _snack('Deploying to the Ubuntu SIEM and testing it (about a minute)...');
    try {
      final v = await ApiService.deployToSiem(_ruleId);
      if (!mounted) return;
      setState(() => _validation = v);
      final d = v['ubuntu_siem'] as Map<String, dynamic>?;
      _snack('Ubuntu SIEM ${'${d?['status'] ?? '?'}'.toUpperCase()}: ${d?['reason'] ?? ''}',
          error: d?['status'] == 'fail');
      _loadIntel();
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    } finally {
      if (mounted) setState(() => _siemDeploying = false);
    }
  }

  // Shows a rule from the server. Any new version must be reviewed again.
  void _applyRule(Map<String, dynamic> rule) {
    _rule = rule;
    _savedText = rule['rule_text'] ?? '';
    _editor.text = _savedText;
    _compileError = null;
    _reviewed = false;
  }

  void _snack(String message, {bool error = false}) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
      content: Text(message),
      backgroundColor: error ? Colors.red.shade700 : null,
    ));
  }

  void _copyRule() {
    Clipboard.setData(ClipboardData(text: _editor.text));
    _snack('YARA rule copied to clipboard');
  }

  Future<void> _save() async {
    if (!_dirty || _saving) return;
    setState(() {
      _saving = true;
      _compileError = null;
    });
    try {
      final r = await ApiService.editRule(_ruleId, _editor.text, _note.text);
      if (!mounted) return;
      setState(() {
        _applyRule(Map<String, dynamic>.from(r['rule']));
        _note.clear();
      });
      _snack(r['message'] ?? 'Saved');
      _loadIntel();        // the server re-analysed the edited rule
      _loadValidation();   // and validated the new version
    } on ApiException catch (e) {
      if (!mounted) return;
      if (e.statusCode == 422) {
        setState(() => _compileError = e.message);
      } else {
        _snack(e.message, error: true);
      }
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Future<void> _approve() async {
    setState(() => _approving = true);
    try {
      final r = await ApiService.approveRule(_ruleId, _reviewed, {
        for (final row in _warnRows)
          '${row['id']}': _justification('${row['id']}').text.trim(),
      });
      if (!mounted) return;
      setState(() => _applyRule(Map<String, dynamic>.from(r['rule'])));
      _snack('Rule approved');
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    } finally {
      if (mounted) setState(() => _approving = false);
    }
  }

  Future<void> _export() async {
    setState(() => _exporting = true);
    try {
      final file = await ApiService.exportRule(_ruleId);
      await saveFile(file.filename, file.bytes);
      if (mounted) _snack('Downloaded ${file.filename}');
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    } finally {
      if (mounted) setState(() => _exporting = false);
    }
  }

  Future<void> _showHistory() async {
    final restored = await showDialog<String>(
      context: context,
      builder: (_) => _VersionHistoryDialog(
        ruleId: _ruleId,
        currentVersion: _rule?['current_version'] ?? 1,
        hasUnsavedChanges: _dirty,
      ),
    );
    if (restored != null && mounted) {
      _snack(restored);
      _fetchRule();
    }
  }

  Future<bool> _confirmDiscard() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: const Text('Discard unsaved changes?'),
        content: const Text('Your edits to this rule have not been saved.'),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('Keep editing')),
          TextButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('Discard',
                  style: TextStyle(color: Colors.redAccent))),
        ],
      ),
    );
    return ok ?? false;
  }

  @override
  Widget build(BuildContext context) {
    return PopScope(
      canPop: !_dirty,
      onPopInvokedWithResult: (didPop, _) async {
        if (didPop) return;
        // Navigator.pop doesn't go through PopScope, so this closes the screen
        if (await _confirmDiscard() && mounted) Navigator.pop(context);
      },
      child: Scaffold(
        backgroundColor: _bg,
        appBar: AppBar(
          backgroundColor: _panel,
          title: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('Rule Review', style: TextStyle(color: Colors.white)),
              Text(widget.filename,
                  style: const TextStyle(color: Colors.white54, fontSize: 12)),
            ],
          ),
          iconTheme: const IconThemeData(color: Colors.white),
          actions: [
            if (_rule != null) ...[
              TextButton.icon(
                onPressed: _showHistory,
                icon: const Icon(Icons.history, size: 16, color: _cyan),
                label: const Text('History', style: TextStyle(color: _cyan)),
              ),
              TextButton.icon(
                onPressed: _copyRule,
                icon: const Icon(Icons.copy, size: 16, color: _cyan),
                label: const Text('Copy Rule', style: TextStyle(color: _cyan)),
              ),
            ],
          ],
        ),
        body: _loading
            ? const Center(child: CircularProgressIndicator(color: _cyan))
            : _rule == null
                ? Center(
                    child: Text(_loadError ?? 'No data',
                        style: const TextStyle(color: Colors.white54)))
                : _buildBody(),
      ),
    );
  }

  Widget _buildBody() {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(24),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Left: rule editor
          Expanded(
            flex: 3,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                _buildStatusRow(),
                const SizedBox(height: 16),
                _buildEditor(),
                if (_compileError != null) ...[
                  const SizedBox(height: 12),
                  _buildCompileError(),
                ],
                const SizedBox(height: 12),
                _buildSaveRow(),
                const SizedBox(height: 20),
                AutomatedReviewPanel(
                  validation: _validation,
                  ruleText: _savedText,
                  revalidating: _revalidating,
                  onRevalidate: _revalidate,
                  kaliLabTesting: _kaliLabTesting,
                  onKaliLabTest: (_labCanUse && _isValid && !_dirty) ? _testInKaliLab : null,
                  siemDeploying: _siemDeploying,
                  onSiemDeploy: (_siemCanUse && _approved && !_dirty) ? _deployToSiem : null,
                ),
                const SizedBox(height: 20),
                if (_intel != null) ...[
                  StrengthPanel(
                    intel: _intel!,
                    refreshing: _refreshingIntel,
                    onRefresh: _refreshIntel,
                  ),
                  const SizedBox(height: 20),
                ],
                if (_hasExplanation) ...[
                  _buildExplanation(),
                  const SizedBox(height: 20),
                ],
                if (_indicators.isNotEmpty) _buildIndicators(),
              ],
            ),
          ),
          const SizedBox(width: 24),
          // Right: review, approve, export
          SizedBox(width: 300, child: _buildReviewPanel()),
        ],
      ),
    );
  }

  Widget _buildStatusRow() {
    return Wrap(
      spacing: 10,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        _approved
            ? _pill('Approved', _green, Icons.verified_user)
            : _pill('Draft', Colors.amberAccent, Icons.edit_note),
        _pill('Version ${_rule?['current_version'] ?? 1}', _cyan, Icons.layers),
        _isValid
            ? _pill('Rule Valid', _green, Icons.verified)
            : _pill('Validation Failed', Colors.red, Icons.error_outline),
        if (_artifact['injection_suspected'] == true)
          Tooltip(
            message: 'This artifact contains text that tries to give the AI '
                'instructions. It was removed before the text was sent to the '
                'model, but review the rule carefully.\n\nMatched: '
                '${List<String>.from(_artifact['injection_matches'] ?? []).join(' | ')}',
            child: _pill('Possible prompt injection', Colors.redAccent,
                Icons.report_gmailerrorred),
          ),
        if (_artifact['source_type'] == 'pdf') ...[
          _pill('Extracted from PDF (${_artifact['pdf_pages'] ?? '?'} pages)', _cyan,
              Icons.picture_as_pdf_outlined),
          TextButton.icon(
            onPressed: _showExtractedText,
            icon: const Icon(Icons.article_outlined, size: 16, color: _cyan),
            label: const Text('View extracted text', style: TextStyle(color: _cyan)),
          ),
        ],
        Text('${_indicators.length} indicators extracted',
            style: const TextStyle(color: Colors.white54, fontSize: 13)),
      ],
    );
  }

  // The cleaned text extracted from the PDF: what the NLP stage and the model
  // saw, so the analyst can check that nothing was lost or garbled.
  Future<void> _showExtractedText() async {
    try {
      final d = await ApiService.getArtifactText(widget.artifactId);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: const Color(0xFF112240),
          title: Text(
              'Extracted text (${d['pdf_pages'] ?? '?'} pages'
              '${d['truncated'] == true ? ', shortened' : ''})',
              style: const TextStyle(color: Colors.white, fontSize: 16)),
          content: SizedBox(
            width: 760,
            height: 520,
            child: SingleChildScrollView(
              child: SelectableText('${d['text'] ?? ''}',
                  style: const TextStyle(
                      color: Colors.white70, fontFamily: 'monospace', fontSize: 12)),
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
          ],
        ),
      );
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    }
  }

  Widget _pill(String label, Color color, IconData icon) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.1),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color),
      ),
      child: Row(mainAxisSize: MainAxisSize.min, children: [
        Icon(icon, color: color, size: 16),
        const SizedBox(width: 6),
        Text(label,
            style: TextStyle(
                color: color, fontWeight: FontWeight.bold, fontSize: 13)),
      ]),
    );
  }

  Widget _buildEditor() {
    return Container(
      width: double.infinity,
      decoration: BoxDecoration(
        color: const Color(0xFF0A1628),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
            color: _dirty
                ? Colors.orangeAccent.withValues(alpha: 0.6)
                : _cyan.withValues(alpha: 0.2)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
            decoration: BoxDecoration(
              border: Border(
                  bottom: BorderSide(color: _cyan.withValues(alpha: 0.2))),
            ),
            child: Row(children: [
              const Icon(Icons.code, color: _cyan, size: 16),
              const SizedBox(width: 8),
              const Text('Generated YARA Rule',
                  style: TextStyle(
                      color: _cyan, fontWeight: FontWeight.bold, fontSize: 13)),
              const SizedBox(width: 10),
              _generatorChip(_rule?['generated_by'] as String?),
              const Spacer(),
              if (_dirty)
                const Text('● Unsaved changes',
                    style: TextStyle(color: Colors.orangeAccent, fontSize: 11))
              else
                const Text('Saved · yara-python validated',
                    style: TextStyle(color: Colors.white38, fontSize: 11)),
            ]),
          ),
          Padding(
            padding: const EdgeInsets.all(16),
            child: TextField(
              controller: _editor,
              readOnly: _saving,
              maxLines: null,
              minLines: 16,
              keyboardType: TextInputType.multiline,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 13,
                color: Color(0xFFE2E8F0),
                height: 1.6,
              ),
              decoration: const InputDecoration.collapsed(
                  hintText: 'rule name { condition: ... }'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildCompileError() {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Colors.red.withValues(alpha: 0.1),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: Colors.red.withValues(alpha: 0.6)),
      ),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const Icon(Icons.error_outline, color: Colors.redAccent, size: 18),
        const SizedBox(width: 8),
        Expanded(
          child: SelectableText(
            '$_compileError\nNot saved. Fix the rule and try again.',
            style: const TextStyle(
                color: Colors.redAccent, fontSize: 12, fontFamily: 'monospace'),
          ),
        ),
      ]),
    );
  }

  Widget _buildSaveRow() {
    return Row(children: [
      Expanded(
        child: TextField(
          controller: _note,
          maxLength: 500,
          style: const TextStyle(color: Colors.white70, fontSize: 13),
          decoration: InputDecoration(
            isDense: true,
            counterText: '',
            hintText: 'Change note (optional), e.g. "require 2 strings"',
            hintStyle: const TextStyle(color: Colors.white24, fontSize: 13),
            filled: true,
            fillColor: _panel,
            border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(8),
                borderSide: BorderSide.none),
          ),
          onSubmitted: (_) => _save(),
        ),
      ),
      const SizedBox(width: 12),
      if (_dirty) ...[
        TextButton(
          onPressed: _saving
              ? null
              : () => setState(() {
                    _editor.text = _savedText;
                    _compileError = null;
                  }),
          child: const Text('Discard', style: TextStyle(color: Colors.white54)),
        ),
        const SizedBox(width: 8),
      ],
      ElevatedButton.icon(
        onPressed: _dirty && !_saving ? _save : null,
        icon: _saving
            ? const SizedBox(
                width: 14,
                height: 14,
                child: CircularProgressIndicator(strokeWidth: 2, color: _bg))
            : const Icon(Icons.save, size: 16),
        label: const Text('Save & Validate'),
        style: ElevatedButton.styleFrom(
          backgroundColor: _cyan,
          foregroundColor: _bg,
          disabledBackgroundColor: Colors.white12,
          disabledForegroundColor: Colors.white38,
          shape:
              RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        ),
      ),
    ]);
  }

  List<Map<String, dynamic>> _listOf(String key) =>
      List<Map<String, dynamic>>.from(
          (_rule?[key] as List?)?.map((e) => Map<String, dynamic>.from(e)) ?? []);

  bool get _hasExplanation =>
      (_rule?['rationale'] as String?)?.isNotEmpty == true ||
      _listOf('rag_sources').isNotEmpty ||
      _listOf('attack_techniques').isNotEmpty ||
      _listOf('observed_behaviours').isNotEmpty;

  Widget _techniqueChips(List<Map<String, dynamic>> techniques, Color color) => Wrap(
        spacing: 8,
        runSpacing: 6,
        children: techniques.map((t) => Tooltip(
              // evidence is a list of strings (Phase 2B) or of
              // {string_id, value} objects (Phase 2C+)
              message: 'Evidence: '
                  '${(t['evidence'] as List? ?? []).map((e) => e is Map ? e['value'] : e).join(', ')}',
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.08),
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(color: color.withValues(alpha: 0.4)),
                ),
                child: Text('${t['id']}  ${t['name']}',
                    style: TextStyle(color: color, fontSize: 11)),
              ),
            )).toList(),
      );

  // "Why this rule": the model's rationale, the knowledge-base rules it was
  // shown as examples (RAG), and ATT&CK techniques suggested by the APIs.
  Widget _buildExplanation() {
    final rationale = _rule?['rationale'] as String?;
    final sources = _listOf('rag_sources');
    final techniques = _listOf('attack_techniques');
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
            const Icon(Icons.lightbulb_outline, color: Colors.amberAccent, size: 18),
            const SizedBox(width: 8),
            const Text('Why this rule',
                style: TextStyle(
                    color: Colors.white, fontWeight: FontWeight.bold, fontSize: 15)),
            const SizedBox(width: 8),
            Text('(from generation, version 1)',
                style: TextStyle(color: Colors.white38, fontSize: 11)),
          ]),
          if (rationale != null && rationale.isNotEmpty) ...[
            const SizedBox(height: 10),
            Text(rationale,
                style: const TextStyle(color: Colors.white70, fontSize: 13, height: 1.5)),
          ],
          if (sources.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text('Based on similar rules:',
                style: TextStyle(color: Colors.white54, fontSize: 12)),
            const SizedBox(height: 6),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: sources.map((s) => Tooltip(
                    message: 'From ${s['repository'] ?? 'unknown'}; similarity '
                        '${s['score']}. Shown to the model as a style example only.',
                    child: Container(
                      padding:
                          const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                      decoration: BoxDecoration(
                        color: _cyan.withValues(alpha: 0.08),
                        borderRadius: BorderRadius.circular(6),
                        border: Border.all(color: _cyan.withValues(alpha: 0.3)),
                      ),
                      child: Text('${s['name']}  ${s['score']}',
                          style: const TextStyle(
                              color: _cyan, fontSize: 11, fontFamily: 'monospace')),
                    ),
                  )).toList(),
            ),
          ],
          if (techniques.isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text('Detected techniques (evidence is a string in the rule; in its meta):',
                style: TextStyle(color: Colors.white54, fontSize: 12)),
            const SizedBox(height: 6),
            _techniqueChips(techniques, Colors.purpleAccent),
          ],
          if (_listOf('observed_behaviours').isNotEmpty) ...[
            const SizedBox(height: 12),
            const Text('Observed behaviours (evidence only in the artifact; not in the rule):',
                style: TextStyle(color: Colors.white54, fontSize: 12)),
            const SizedBox(height: 6),
            _techniqueChips(_listOf('observed_behaviours'), Colors.blueGrey.shade200),
          ],
        ],
      ),
    );
  }

  // Extracted indicators as a table: type, value, which extractor found it
  // (Found by: NLP = the local spaCy pipeline, regex, or both) and its
  // sentence context (malicious / benign / unclear, with the cue word).
  // Artifacts uploaded before Phase 2D have no Found by / Context: "-".
  // Above the table: family / actor / organisation names the NLP stage found.
  Widget _buildIndicators() {
    final entities = _artifact['nlp_entities'] is Map
        ? Map<String, dynamic>.from(_artifact['nlp_entities'])
        : null;
    List<String> names(String key) => List<Map<String, dynamic>>.from(
            (entities?[key] as List? ?? []).map((e) => Map<String, dynamic>.from(e)))
        .map((e) => '${e['name']}')
        .toList();
    final families = names('families'), actors = names('actors');
    final orgs = [...names('organisations'), ...names('products')];
    const head = TextStyle(color: Colors.white54, fontSize: 11, fontWeight: FontWeight.bold);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(children: [
          const Text('Extracted Indicators',
              style: TextStyle(
                  color: Colors.white, fontWeight: FontWeight.bold, fontSize: 16)),
          const SizedBox(width: 10),
          if (_artifact['nlp_mode'] != null)
            Text('NLP: ${nlpModeName('${_artifact['nlp_mode']}')}',
                style: const TextStyle(color: Colors.white38, fontSize: 11)),
        ]),
        if (entities != null) ...[
          const SizedBox(height: 8),
          _namesLine('Families', families, Colors.redAccent),
          _namesLine('Threat actors', actors, Colors.orangeAccent),
          _namesLine('Organisations / products', orgs, Colors.white60),
        ],
        const SizedBox(height: 10),
        Container(
          decoration: BoxDecoration(
            color: Colors.black12,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: Colors.white12),
          ),
          child: Table(
            columnWidths: const {
              0: FixedColumnWidth(110),
              1: FlexColumnWidth(),
              2: FixedColumnWidth(105),
              3: FixedColumnWidth(150),
            },
            defaultVerticalAlignment: TableCellVerticalAlignment.middle,
            children: [
              TableRow(
                decoration: const BoxDecoration(
                    border: Border(bottom: BorderSide(color: Colors.white12))),
                children: [
                  _cell(const Text('Type', style: head)),
                  _cell(const Text('Value', style: head)),
                  _cell(const Text('Found by', style: head)),
                  _cell(const Text('Context', style: head)),
                ],
              ),
              ..._indicators.map((ind) {
                final color = _indicatorColor('${ind['type'] ?? ''}');
                final value = '${ind['value']}';
                final foundBy = switch (ind['found_by']) {
                  'nlp' => 'NLP',
                  'regex' => 'Pattern (regex)',
                  'both' => 'NLP + pattern',
                  _ => '-',
                };
                final context = ind['context'] as String?;
                final ctxColor = switch (context) {
                  'malicious' => Colors.redAccent,
                  'benign' => _green,
                  _ => Colors.white38,
                };
                return TableRow(children: [
                  _cell(Text(stringKindName(ind['type']),
                      style: TextStyle(
                          color: color, fontSize: 11, fontWeight: FontWeight.bold))),
                  _cell(Tooltip(
                    message: ind['defanged'] == true
                        ? '$value\n(written defanged in the report; shown refanged)'
                        : value,
                    child: Text(
                      '${value.length > 70 ? '${value.substring(0, 70)}…' : value}'
                      '${ind['defanged'] == true ? '  [defanged]' : ''}',
                      style: const TextStyle(
                          color: Colors.white70, fontSize: 11, fontFamily: 'monospace'),
                    ),
                  )),
                  _cell(Text(foundBy,
                      style: const TextStyle(color: Colors.white60, fontSize: 11))),
                  _cell(Text(
                      context == null
                          ? '-'
                          : '$context${ind['cue'] != null ? ' ("${ind['cue']}")' : ''}',
                      style: TextStyle(color: ctxColor, fontSize: 11))),
                ]);
              }),
            ],
          ),
        ),
      ],
    );
  }

  Widget _cell(Widget child) =>
      Padding(padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 5), child: child);

  Widget _namesLine(String label, List<String> names, Color color) => Padding(
        padding: const EdgeInsets.only(bottom: 3),
        child: Text.rich(TextSpan(children: [
          TextSpan(
              text: '$label: ',
              style: const TextStyle(color: Colors.white54, fontSize: 12)),
          TextSpan(
              text: names.isEmpty ? 'none found' : names.join(', '),
              style: TextStyle(
                  color: names.isEmpty ? Colors.white30 : color, fontSize: 12)),
        ])),
      );

  // The right-hand panel: the automated checklist rows, a justification box
  // for each WARN row, the "I reviewed" tick and Approve / Export. An approved
  // rule shows the checklist its approval was based on (or, for rules
  // approved before Phase 3A, the old manual ticks).
  Widget _buildReviewPanel() {
    final canApprove = !_approved && !_dirty && _isValid && _validationUsable &&
        !_hasFail && _reviewed && _allJustified && !_approving;
    String? approveHint;
    if (_approved) {
      approveHint = 'Edits will send the rule back to draft.';
    } else if (_dirty) {
      approveHint = 'Save your changes before approving.';
    } else if (!_isValid) {
      approveHint = 'The rule must compile before it can be approved.';
    } else if (_validation == null) {
      approveHint = 'Validate the rule first (Re-validate).';
    } else if (_validation!['stale'] == true) {
      approveHint = 'The rule changed: re-validate before approving.';
    } else if (_hasFail) {
      approveHint = 'Fix the FAIL rows; a failing rule cannot be approved.';
    } else if (!_allJustified) {
      approveHint = 'Justify each warning (at least $_minJustification characters).';
    } else if (!_reviewed) {
      approveHint = 'Confirm that you reviewed the automated results.';
    }

    return Container(
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: _panel,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: Colors.white12),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text('Review & approve',
              style: TextStyle(
                  color: Colors.white,
                  fontWeight: FontWeight.bold,
                  fontSize: 15)),
          const SizedBox(height: 4),
          const Text('The checks are automated; you decide. FAIL blocks approval, '
              'each WARN needs your justification.',
              style: TextStyle(color: Colors.white38, fontSize: 11)),
          const SizedBox(height: 14),
          if (_approved)
            ..._approvedSnapshot()
          else ...[
            ..._rows.map((r) => Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                    Icon(statusIcon(r['status']), color: statusColor(r['status']), size: 16),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text('${r['label']}',
                          style: const TextStyle(color: Colors.white70, fontSize: 12)),
                    ),
                  ]),
                )),
            if (_warnRows.isNotEmpty && !_hasFail) ...[
              const SizedBox(height: 10),
              const Text('Justify each warning:',
                  style: TextStyle(color: Colors.white54, fontSize: 12)),
              const SizedBox(height: 6),
              ..._warnRows.map((r) => Padding(
                    padding: const EdgeInsets.only(bottom: 8),
                    child: TextField(
                      controller: _justification('${r['id']}'),
                      maxLines: 2,
                      style: const TextStyle(color: Colors.white, fontSize: 12),
                      decoration: InputDecoration(
                        isDense: true,
                        labelText: '${r['label']}',
                        labelStyle: const TextStyle(color: Colors.amberAccent, fontSize: 11),
                        hintText: 'Why is this acceptable?',
                        hintStyle: const TextStyle(color: Colors.white24, fontSize: 11),
                        enabledBorder: const OutlineInputBorder(
                            borderSide: BorderSide(color: Colors.white24)),
                        focusedBorder: const OutlineInputBorder(
                            borderSide: BorderSide(color: Colors.amberAccent)),
                      ),
                    ),
                  )),
            ],
            CheckboxListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              title: const Text('I reviewed the automated results',
                  style: TextStyle(color: Colors.white70, fontSize: 13)),
              value: _reviewed,
              activeColor: _cyan,
              checkColor: _bg,
              onChanged: _validationUsable && !_hasFail
                  ? (v) => setState(() => _reviewed = v ?? false)
                  : null,
            ),
          ],

          const SizedBox(height: 12),
          const Divider(color: Colors.white12),
          const SizedBox(height: 12),

          if (_approved) ...[
            Row(children: [
              const Icon(Icons.verified_user, color: _green, size: 16),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  'Approved by ${_rule?['approved_by_name'] ?? 'unknown'}\n'
                  '${_rule?['approved_at'] ?? ''} UTC',
                  style: const TextStyle(color: Colors.white70, fontSize: 12),
                ),
              ),
            ]),
            const SizedBox(height: 12),
          ],

          SizedBox(
            width: double.infinity,
            child: ElevatedButton.icon(
              onPressed: canApprove ? _approve : null,
              icon: _approving
                  ? const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(
                          strokeWidth: 2, color: _bg))
                  : const Icon(Icons.check_circle, size: 16),
              label: Text(_approved ? 'Approved' : 'Approve Rule'),
              style: ElevatedButton.styleFrom(
                backgroundColor: _green,
                foregroundColor: _bg,
                disabledBackgroundColor: Colors.white12,
                disabledForegroundColor: Colors.white38,
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(8)),
              ),
            ),
          ),
          const SizedBox(height: 10),
          SizedBox(
            width: double.infinity,
            child: OutlinedButton.icon(
              onPressed: _approved && !_exporting ? _export : null,
              icon: const Icon(Icons.download, size: 16),
              label: const Text('Export .yar'),
              style: OutlinedButton.styleFrom(
                foregroundColor: _green,
                side: BorderSide(
                    color: _approved ? _green : Colors.white12),
                shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(8)),
              ),
            ),
          ),
          if (approveHint != null)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(approveHint,
                  style: const TextStyle(color: Colors.white38, fontSize: 11),
                  textAlign: TextAlign.center),
            ),
          if (!_approved)
            const Padding(
              padding: EdgeInsets.only(top: 4),
              child: Text('Only approved rules can be exported.',
                  style: TextStyle(color: Colors.white24, fontSize: 11),
                  textAlign: TextAlign.center),
            ),
        ],
      ),
    );
  }

  // What an approval was based on: the automated rows with the analyst's
  // justifications (Phase 3A), or the old manually ticked items.
  List<Widget> _approvedSnapshot() {
    final snap = _rule?['checklist'];
    if (snap is Map && snap['format'] == 'automated-v1') {
      final rows = AutomatedReviewPanel.maps(snap['rows']);
      return [
        Text('Approved on validation #${snap['validation_id']} '
            '(version ${snap['validated_version']}, ${snap['validation_status']})',
            style: const TextStyle(color: Colors.white54, fontSize: 11)),
        const SizedBox(height: 8),
        ...rows.map((r) => Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Icon(statusIcon(r['status']), color: statusColor(r['status']), size: 16),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                      '${r['label']}'
                      '${r['justification'] != null ? '\n“${r['justification']}”' : ''}',
                      style: const TextStyle(color: Colors.white70, fontSize: 12)),
                ),
              ]),
            )),
        if (snap['lab_testing'] is Map && snap['lab_testing']['note'] != null)
          noLabNote('${snap['lab_testing']['note']}'),
      ];
    }
    if (snap is Map) {
      // approved before Phase 3A: the manual checklist
      return [
        const Text('Manual checklist (approved before automated review):',
            style: TextStyle(color: Colors.white54, fontSize: 11)),
        const SizedBox(height: 6),
        ...snap.entries.map((e) => Row(children: [
              Icon(e.value == true ? Icons.check_box : Icons.check_box_outline_blank,
                  color: _cyan, size: 16),
              const SizedBox(width: 8),
              Expanded(
                  child: Text('${e.key}',
                      style: const TextStyle(color: Colors.white70, fontSize: 12))),
            ])),
      ];
    }
    return const [];
  }

  // Shows which model wrote the rule, e.g. "gemini:gemini-3.6-flash",
  // "ollama:qwen2.5-coder:3b" or "template". Old rules have no value.
  Widget _generatorChip(String? generatedBy) {
    if (generatedBy == null || generatedBy.isEmpty) {
      return const SizedBox.shrink();
    }
    final sep = generatedBy.indexOf(':');
    final provider = sep == -1 ? generatedBy : generatedBy.substring(0, sep);
    final model = sep == -1 ? '' : generatedBy.substring(sep + 1);

    String label;
    Color color;
    IconData icon;
    switch (provider) {
      case 'gemini':
        // "gemini-3.6-flash" -> "Gemini 3.6 Flash"
        label = model
            .split('-')
            .map((w) => w.isEmpty ? w : w[0].toUpperCase() + w.substring(1))
            .join(' ');
        color = _green;
        icon = Icons.cloud_outlined;
        break;
      case 'ollama':
        label = 'Local: $model';
        color = Colors.purpleAccent;
        icon = Icons.computer;
        break;
      case 'template':
        label = 'Fallback template';
        color = Colors.orangeAccent;
        icon = Icons.warning_amber_rounded;
        break;
      default:
        label = generatedBy;
        color = Colors.white54;
        icon = Icons.help_outline;
    }

    return Tooltip(
      message: provider == 'template'
          ? 'No AI model was available; this rule is a basic template'
          : 'Generated by $generatedBy',
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
        decoration: BoxDecoration(
          color: color.withValues(alpha: 0.1),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: color.withValues(alpha: 0.6)),
        ),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          Icon(icon, color: color, size: 12),
          const SizedBox(width: 4),
          Text(label,
              style: TextStyle(
                  color: color, fontSize: 11, fontWeight: FontWeight.bold)),
        ]),
      ),
    );
  }

  Color _indicatorColor(String type) {
    switch (type) {
      case 'ip_address':   return Colors.redAccent;
      case 'domain':       return Colors.orangeAccent;
      case 'url':          return Colors.purpleAccent;
      case 'registry_key': return Colors.yellowAccent;
      case 'file_path':    return Colors.blueAccent;
      case 'api_import':   return _green;
      case 'file':         return Colors.tealAccent;
      default:             return _cyan;
    }
  }
}

// Lists a rule's versions; each can be viewed read-only or restored.
// Pops with a message when a version was restored.
class _VersionHistoryDialog extends StatefulWidget {
  final int ruleId;
  final int currentVersion;
  final bool hasUnsavedChanges;

  const _VersionHistoryDialog({
    required this.ruleId,
    required this.currentVersion,
    required this.hasUnsavedChanges,
  });

  @override
  State<_VersionHistoryDialog> createState() => _VersionHistoryDialogState();
}

class _VersionHistoryDialogState extends State<_VersionHistoryDialog> {
  List<dynamic>? _versions;
  String? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    ApiService.getRuleVersions(widget.ruleId).then(
      (v) => setState(() => _versions = v),
      onError: (e) => setState(() => _error = '$e'),
    );
  }

  Future<void> _view(int version) async {
    setState(() => _busy = true);
    try {
      final v = await ApiService.getRuleVersion(widget.ruleId, version);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: _panel,
          title: Text('Version $version (read-only)'),
          content: SizedBox(
            width: 640,
            child: SingleChildScrollView(
              child: SelectableText(
                v['rule_text'] ?? '',
                style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    color: Color(0xFFE2E8F0),
                    height: 1.5),
              ),
            ),
          ),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('Close')),
          ],
        ),
      );
    } catch (e) {
      if (mounted) setState(() => _error = '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _restore(int version) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: Text('Restore version $version?'),
        content: Text(
          'Version $version will be copied into a new version '
          '${widget.currentVersion + 1}. No history is deleted, and the rule '
          'goes back to draft until it is approved again.'
          '${widget.hasUnsavedChanges ? '\n\nYour unsaved edits will be lost.' : ''}',
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('Cancel')),
          TextButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('Restore')),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    setState(() => _busy = true);
    try {
      final r = await ApiService.restoreRuleVersion(widget.ruleId, version);
      if (mounted) Navigator.pop(context, r['message'] ?? 'Version restored');
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = '$e';
          _busy = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      backgroundColor: _panel,
      title: const Row(children: [
        Icon(Icons.history, color: _cyan),
        SizedBox(width: 8),
        Text('Version History'),
      ]),
      content: SizedBox(
        width: 640,
        height: 420,
        child: Column(children: [
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Text(_error!,
                  style: const TextStyle(color: Colors.redAccent)),
            ),
          if (_busy) const LinearProgressIndicator(color: _cyan),
          Expanded(
            child: _versions == null
                ? (_error == null
                    ? const Center(
                        child: CircularProgressIndicator(color: _cyan))
                    : const SizedBox.shrink())
                : ListView.separated(
                    itemCount: _versions!.length,
                    separatorBuilder: (_, __) =>
                        const Divider(color: Colors.white12, height: 1),
                    itemBuilder: (_, i) => _versionTile(_versions![i]),
                  ),
          ),
        ]),
      ),
      actions: [
        TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('Close')),
      ],
    );
  }

  Widget _versionTile(Map<String, dynamic> v) {
    final version = v['version'] as int;
    final isCurrent = version == widget.currentVersion;
    final valid = v['is_valid'] == 1;
    final note = v['change_note'] as String?;
    return ListTile(
      contentPadding: const EdgeInsets.symmetric(horizontal: 4),
      leading: CircleAvatar(
        radius: 18,
        backgroundColor: (isCurrent ? _green : _cyan).withValues(alpha: 0.15),
        child: Text('v$version',
            style: TextStyle(
                color: isCurrent ? _green : _cyan,
                fontSize: 12,
                fontWeight: FontWeight.bold)),
      ),
      title: Row(children: [
        Text(v['source'] ?? '',
            style: const TextStyle(color: Colors.white, fontSize: 14)),
        if (isCurrent)
          const Padding(
            padding: EdgeInsets.only(left: 8),
            child: Text('current',
                style: TextStyle(color: _green, fontSize: 11)),
          ),
        if (!valid)
          const Padding(
            padding: EdgeInsets.only(left: 8),
            child: Text('does not compile',
                style: TextStyle(color: Colors.redAccent, fontSize: 11)),
          ),
      ]),
      subtitle: Text(
        '${v['created_by_name'] ?? 'unknown'} · ${v['created'] ?? ''} UTC'
        '${note != null && note.isNotEmpty ? '\n$note' : ''}',
        style: const TextStyle(color: Colors.white54, fontSize: 12),
      ),
      isThreeLine: note != null && note.isNotEmpty,
      trailing: Row(mainAxisSize: MainAxisSize.min, children: [
        IconButton(
          tooltip: 'View',
          icon: const Icon(Icons.visibility, color: Colors.white54, size: 18),
          onPressed: _busy ? null : () => _view(version),
        ),
        IconButton(
          tooltip: isCurrent ? 'This is the current version' : 'Restore',
          icon: const Icon(Icons.restore, size: 18),
          color: _cyan,
          onPressed: _busy || isCurrent ? null : () => _restore(version),
        ),
      ]),
    );
  }
}
