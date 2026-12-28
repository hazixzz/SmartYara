import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';
import '../services/api_service.dart';
import '../services/route_observer.dart';
import '../screens/login_screen.dart';
import '../screens/upload_screen.dart';
import '../screens/rule_review_screen.dart';
import '../screens/history_screen.dart';
import '../screens/users_screen.dart';
import '../screens/audit_log_screen.dart';

class DashboardScreen extends StatefulWidget {
  const DashboardScreen({super.key});
  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> with RouteAware {
  Map<String, dynamic>? _stats;
  List<dynamic> _artifacts = [];
  bool _loading = true;
  String _username = '';
  bool _isAdmin = false;   // only hides menu items; the server enforces roles

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final route = ModalRoute.of(context);
    if (route != null) routeObserver.subscribe(this, route);
  }

  @override
  void dispose() {
    routeObserver.unsubscribe(this);
    super.dispose();
  }

  // Back on the dashboard from any screen (upload -> review -> approve ->
  // back, history, admin pages): counts and statuses may have changed.
  @override
  void didPopNext() => _load();

  Future<void> _load() async {
    setState(() => _loading = true);
    try {
      final prefs = await SharedPreferences.getInstance();
      _username = prefs.getString('username') ?? 'Analyst';
      // the role may have changed since login, so ask the server
      final me = await ApiService.getMe();
      final stats = await ApiService.getDashboardStats();
      final artifacts = await ApiService.getArtifacts();
      if (!mounted) return;
      setState(() {
        _isAdmin = me['role'] == 'admin';
        _stats = stats;
        _artifacts = artifacts;
        _loading = false;
      });
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() => _loading = false);
      // disabled account or expired token: back to the login screen
      if (e.statusCode == 401) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text(e.message)));
        _logout();
      }
    } catch (e) {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _changePassword() async {
    final current = TextEditingController();
    final next = TextEditingController();
    final message = await showDialog<String>(
      context: context,
      builder: (ctx) => _ChangePasswordDialog(current: current, next: next),
    );
    current.dispose();
    next.dispose();
    if (message != null && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(message)));
    }
  }

  void _openAdmin(Widget screen) {
    Navigator.push(context, MaterialPageRoute(builder: (_) => screen));
  }

  Future<void> _logout() async {
    await ApiService.clearToken();
    if (mounted) {
      Navigator.pushReplacement(context,
          MaterialPageRoute(builder: (_) => const LoginScreen()));
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: const Color(0xFF0D1B2A),
      appBar: AppBar(
        backgroundColor: const Color(0xFF112240),
        elevation: 0,
        title: Row(children: [
          const Icon(Icons.security, color: Color(0xFF00D4FF), size: 24),
          const SizedBox(width: 10),
          const Text('SmartYARA',
              style: TextStyle(color: Color(0xFF00D4FF),
                  fontWeight: FontWeight.bold, fontSize: 20)),
          const SizedBox(width: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
            decoration: BoxDecoration(
              color: const Color(0xFF00D4FF).withValues(alpha: 0.1),
              borderRadius: BorderRadius.circular(4),
              border: Border.all(color: const Color(0xFF00D4FF).withValues(alpha: 0.3)),
            ),
            child: const Text('ANALYST DASHBOARD',
                style: TextStyle(color: Color(0xFF00D4FF),
                    fontSize: 10, letterSpacing: 1.5)),
          ),
        ]),
        actions: [
          TextButton.icon(
            onPressed: () async {
              await Navigator.push(context,
                  MaterialPageRoute(builder: (_) => const HistoryScreen()));
            },
            icon: const Icon(Icons.history, color: Color(0xFF00D4FF), size: 18),
            label: const Text('History',
                style: TextStyle(color: Color(0xFF00D4FF))),
          ),
          if (_isAdmin)
            PopupMenuButton<String>(
              tooltip: 'Admin',
              color: const Color(0xFF112240),
              onSelected: (choice) => _openAdmin(choice == 'users'
                  ? const UsersScreen()
                  : const AuditLogScreen()),
              itemBuilder: (_) => const [
                PopupMenuItem(
                  value: 'users',
                  child: ListTile(
                      leading: Icon(Icons.manage_accounts),
                      title: Text('Manage Users')),
                ),
                PopupMenuItem(
                  value: 'audit',
                  child: ListTile(
                      leading: Icon(Icons.fact_check),
                      title: Text('Audit Logs')),
                ),
              ],
              child: const Padding(
                padding: EdgeInsets.symmetric(horizontal: 12),
                child: Row(children: [
                  Icon(Icons.admin_panel_settings,
                      color: Colors.amberAccent, size: 18),
                  SizedBox(width: 6),
                  Text('Admin', style: TextStyle(color: Colors.amberAccent)),
                  Icon(Icons.arrow_drop_down, color: Colors.amberAccent),
                ]),
              ),
            ),
          const SizedBox(width: 8),
          Padding(
            padding: const EdgeInsets.only(right: 8),
            child: Row(children: [
              const Icon(Icons.person, color: Colors.white54, size: 18),
              const SizedBox(width: 6),
              Text(_username,
                  style: const TextStyle(color: Colors.white70, fontSize: 14)),
            ]),
          ),
          IconButton(
            icon: const Icon(Icons.key, color: Colors.white54),
            tooltip: 'Change password',
            onPressed: _changePassword,
          ),
          IconButton(
            icon: const Icon(Icons.logout, color: Colors.white54),
            tooltip: 'Logout',
            onPressed: _logout,
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () async {
          await Navigator.push(context,
              MaterialPageRoute(builder: (_) => const UploadScreen()));
        },
        backgroundColor: const Color(0xFF00D4FF),
        foregroundColor: const Color(0xFF0D1B2A),
        icon: const Icon(Icons.upload_file),
        label: const Text('Upload Artifact',
            style: TextStyle(fontWeight: FontWeight.bold)),
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator(
              color: Color(0xFF00D4FF)))
          : RefreshIndicator(
              onRefresh: _load,
              child: SingleChildScrollView(
                physics: const AlwaysScrollableScrollPhysics(),
                padding: const EdgeInsets.all(24),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    _buildStatsRow(),
                    const SizedBox(height: 32),
                    const Text('Recent Artifacts',
                        style: TextStyle(fontSize: 18,
                            fontWeight: FontWeight.bold, color: Colors.white)),
                    const SizedBox(height: 16),
                    _buildArtifactList(),
                  ],
                ),
              ),
            ),
    );
  }

  Widget _buildStatsRow() {
    final s = _stats ?? {};
    return GridView.count(
      crossAxisCount: 3,
      shrinkWrap: true,
      physics: const NeverScrollableScrollPhysics(),
      crossAxisSpacing: 16,
      mainAxisSpacing: 16,
      childAspectRatio: 2.4,
      children: [
        _statCard('Artifacts', '${s['total_artifacts'] ?? 0}',
            Icons.folder_open, const Color(0xFF00D4FF)),
        _statCard('Rules Generated', '${s['total_rules'] ?? 0}',
            Icons.code, const Color(0xFF00FF88)),
        _statCard('Valid Rules', '${s['valid_rules'] ?? 0}',
            Icons.verified, const Color(0xFF00D4FF)),
        _statCard('Indicators', '${s['total_indicators'] ?? 0}',
            Icons.label, Colors.orangeAccent),
        _statCard('Approved Rules', '${s['approved_rules'] ?? 0}',
            Icons.verified_user, const Color(0xFF00FF88)),
        _statCard('Draft Rules', '${s['draft_rules'] ?? 0}',
            Icons.edit_note, Colors.amberAccent),
      ],
    );
  }

  Widget _statCard(String label, String value, IconData icon, Color color) {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: const Color(0xFF112240),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: 0.2)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisAlignment: MainAxisAlignment.spaceBetween,
        children: [
          Icon(icon, color: color, size: 22),
          Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(value,
                  style: TextStyle(fontSize: 28,
                      fontWeight: FontWeight.bold, color: color)),
              Text(label,
                  style: const TextStyle(fontSize: 12, color: Colors.white54)),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildArtifactList() {
    if (_artifacts.isEmpty) {
      return Container(
        padding: const EdgeInsets.all(40),
        decoration: BoxDecoration(
          color: const Color(0xFF112240),
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: Colors.white12),
        ),
        child: const Center(
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Icon(Icons.inbox, color: Colors.white24, size: 48),
            SizedBox(height: 12),
            Text('No artifacts yet',
                style: TextStyle(color: Colors.white38, fontSize: 16)),
            Text('Upload a malware artifact to generate a YARA rule',
                style: TextStyle(color: Colors.white24, fontSize: 13)),
          ]),
        ),
      );
    }

    return Column(
      children: _artifacts.map((a) => _artifactTile(a)).toList(),
    );
  }

  Widget _artifactTile(Map<String, dynamic> a) {
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      decoration: BoxDecoration(
        color: const Color(0xFF112240),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: Colors.white12),
      ),
      child: ListTile(
        contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
        leading: Container(
          width: 42, height: 42,
          decoration: BoxDecoration(
            color: const Color(0xFF00D4FF).withValues(alpha: 0.1),
            borderRadius: BorderRadius.circular(8),
          ),
          child: const Icon(Icons.insert_drive_file,
              color: Color(0xFF00D4FF), size: 22),
        ),
        title: Text(a['filename'] ?? '',
            style: const TextStyle(color: Colors.white,
                fontWeight: FontWeight.w600)),
        subtitle: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const SizedBox(height: 4),
            Text(
              '${a['indicator_count'] ?? 0} indicators extracted'
              '${a['status'] == null ? '' : ' · ${a['status'] == 'approved' ? 'Approved' : 'Draft'}'}'
              '${a['current_version'] == null ? '' : ' · v${a['current_version']}'}',
              style: const TextStyle(color: Colors.white54, fontSize: 12)),
            Text(
              'SHA-256: ${(a['filehash'] ?? '').toString().substring(0, 16)}...',
              style: const TextStyle(
                  color: Colors.white38, fontSize: 11,
                  fontFamily: 'monospace'),
            ),
          ],
        ),
        trailing: ElevatedButton.icon(
          onPressed: () async {
            await Navigator.push(context,
                MaterialPageRoute(
                    builder: (_) =>
                        RuleReviewScreen(artifactId: a['id'],
                            filename: a['filename'])));
          },
          icon: const Icon(Icons.code, size: 16),
          label: const Text('View Rule'),
          style: ElevatedButton.styleFrom(
            backgroundColor: const Color(0xFF00D4FF).withValues(alpha: 0.15),
            foregroundColor: const Color(0xFF00D4FF),
            side: const BorderSide(color: Color(0xFF00D4FF), width: 1),
            shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(8)),
          ),
        ),
      ),
    );
  }
}

// Asks for the current and new password; pops with the server's message.
class _ChangePasswordDialog extends StatefulWidget {
  final TextEditingController current;
  final TextEditingController next;
  const _ChangePasswordDialog({required this.current, required this.next});

  @override
  State<_ChangePasswordDialog> createState() => _ChangePasswordDialogState();
}

class _ChangePasswordDialogState extends State<_ChangePasswordDialog> {
  String? _error;
  bool _saving = false;

  Future<void> _save() async {
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final message = await ApiService.changePassword(
          widget.current.text, widget.next.text);
      if (mounted) Navigator.pop(context, message);
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = '$e';
          _saving = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      backgroundColor: const Color(0xFF112240),
      title: const Text('Change password'),
      content: SizedBox(
        width: 360,
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          TextField(
            controller: widget.current,
            obscureText: true,
            autofocus: true,
            decoration: const InputDecoration(labelText: 'Current password'),
          ),
          TextField(
            controller: widget.next,
            obscureText: true,
            decoration: InputDecoration(
                labelText: 'New password',
                helperText: ApiService.passwordRule,
                helperMaxLines: 2),
            onSubmitted: (_) => _save(),
          ),
          const Padding(
            padding: EdgeInsets.only(top: 12),
            child: Text('You will be signed out everywhere else.',
                style: TextStyle(color: Colors.white38, fontSize: 12)),
          ),
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(_error!,
                  style: const TextStyle(color: Colors.redAccent, fontSize: 12)),
            ),
        ]),
      ),
      actions: [
        TextButton(
            onPressed: _saving ? null : () => Navigator.pop(context),
            child: const Text('Cancel')),
        TextButton(
            onPressed: _saving ? null : _save, child: const Text('Change')),
      ],
    );
  }
}
