import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';
import '../services/api_service.dart';

const _bg = Color(0xFF0D1B2A);
const _panel = Color(0xFF112240);
const _cyan = Color(0xFF00D4FF);
const _green = Color(0xFF00FF88);

// Admin only: list, create, change role, enable/disable, unlock and reset
// passwords. The server enforces all of this; the UI just hides the menu.
class UsersScreen extends StatefulWidget {
  const UsersScreen({super.key});
  @override
  State<UsersScreen> createState() => _UsersScreenState();
}

class _UsersScreenState extends State<UsersScreen> {
  List<dynamic> _users = [];
  bool _loading = true;
  String? _error;
  String _me = '';

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final prefs = await SharedPreferences.getInstance();
      _me = prefs.getString('username') ?? '';
      final users = await ApiService.adminListUsers();
      if (!mounted) return;
      setState(() {
        _users = users;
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

  void _snack(String message, {bool error = false}) {
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
      content: Text(message),
      backgroundColor: error ? Colors.red.shade700 : null,
    ));
  }

  // Runs an admin action, then reloads; shows the server's message on error
  Future<void> _run(Future<String> Function() action) async {
    try {
      final message = await action();
      if (mounted) _snack(message);
    } catch (e) {
      if (mounted) _snack('$e', error: true);
    }
    _load();
  }

  Future<void> _createUser() async {
    final created = await showDialog<bool>(
      context: context,
      builder: (_) => const _CreateUserDialog(),
    );
    if (created == true) _load();
  }

  Future<void> _resetPassword(Map<String, dynamic> u) async {
    final controller = TextEditingController();
    final password = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: Text('Reset password for ${u['username']}'),
        content: TextField(
          controller: controller,
          obscureText: true,
          autofocus: true,
          decoration: InputDecoration(
              labelText: 'New password',
              helperText: ApiService.passwordRule,
              helperMaxLines: 2),
          onSubmitted: (v) => Navigator.pop(ctx, v),
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('Cancel')),
          TextButton(
              onPressed: () => Navigator.pop(ctx, controller.text),
              child: const Text('Reset')),
        ],
      ),
    );
    controller.dispose();
    if (password == null || password.isEmpty) return;
    _run(() => ApiService.adminResetPassword(u['id'], password));
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: _bg,
      appBar: AppBar(
        backgroundColor: _panel,
        title: const Text('Manage Users', style: TextStyle(color: Colors.white)),
        iconTheme: const IconThemeData(color: Colors.white),
        actions: [
          IconButton(
            tooltip: 'Refresh',
            icon: const Icon(Icons.refresh, color: Colors.white54),
            onPressed: _load,
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _createUser,
        backgroundColor: _cyan,
        foregroundColor: _bg,
        icon: const Icon(Icons.person_add),
        label: const Text('New User',
            style: TextStyle(fontWeight: FontWeight.bold)),
      ),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: _loading
            ? const Center(child: CircularProgressIndicator(color: _cyan))
            : _error != null
                ? Center(
                    child: Text(_error!,
                        style: const TextStyle(color: Colors.redAccent)))
                : _buildTable(),
      ),
    );
  }

  Widget _buildTable() {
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
            headingTextStyle: const TextStyle(
                color: Colors.white54, fontWeight: FontWeight.bold, fontSize: 12),
            dataTextStyle: const TextStyle(color: Colors.white70, fontSize: 13),
            columns: const [
              DataColumn(label: Text('USERNAME')),
              DataColumn(label: Text('ROLE')),
              DataColumn(label: Text('ACTIVE')),
              DataColumn(label: Text('LAST LOGIN (UTC)')),
              DataColumn(label: Text('LOGIN STATUS')),
              DataColumn(label: Text('ACTIONS')),
            ],
            rows: _users.map((raw) {
              final u = Map<String, dynamic>.from(raw);
              final isMe = u['username'] == _me;
              final locked = u['locked_until'] != null;
              return DataRow(cells: [
                DataCell(Row(mainAxisSize: MainAxisSize.min, children: [
                  Text(u['username'] ?? '',
                      style: const TextStyle(
                          color: Colors.white, fontWeight: FontWeight.w600)),
                  if (isMe)
                    const Padding(
                      padding: EdgeInsets.only(left: 6),
                      child: Text('(you)',
                          style: TextStyle(color: Colors.white38, fontSize: 11)),
                    ),
                ])),
                DataCell(DropdownButtonHideUnderline(
                  child: DropdownButton<String>(
                    value: u['role'],
                    dropdownColor: _panel,
                    style: TextStyle(
                        color: u['role'] == 'admin' ? Colors.amberAccent : Colors.white70,
                        fontSize: 13),
                    items: const [
                      DropdownMenuItem(value: 'analyst', child: Text('Analyst')),
                      DropdownMenuItem(value: 'admin', child: Text('Admin')),
                    ],
                    // you can't demote yourself (the server checks this too)
                    onChanged: isMe
                        ? null
                        : (role) {
                            if (role == null || role == u['role']) return;
                            _run(() async {
                              await ApiService.adminUpdateUser(u['id'], role: role);
                              return '${u['username']} is now $role';
                            });
                          },
                  ),
                )),
                DataCell(Switch(
                  value: u['is_active'] == true,
                  activeThumbColor: _green,
                  onChanged: isMe
                      ? null
                      : (active) => _run(() async {
                            await ApiService.adminUpdateUser(u['id'], isActive: active);
                            return '${u['username']} ${active ? 'enabled' : 'disabled'}';
                          }),
                )),
                DataCell(Text(u['last_login'] ?? 'never')),
                DataCell(locked
                    ? Tooltip(
                        message: 'Locked until ${u['locked_until']} UTC',
                        child: const Text('Locked',
                            style: TextStyle(color: Colors.redAccent)),
                      )
                    : Text((u['failed_logins'] ?? 0) > 0
                        ? '${u['failed_logins']} failed attempt(s)'
                        : 'OK')),
                DataCell(Row(mainAxisSize: MainAxisSize.min, children: [
                  IconButton(
                    tooltip: 'Reset password',
                    icon: const Icon(Icons.key, color: _cyan, size: 18),
                    onPressed: () => _resetPassword(u),
                  ),
                  if (locked || (u['failed_logins'] ?? 0) > 0)
                    IconButton(
                      tooltip: 'Unlock account',
                      icon: const Icon(Icons.lock_open,
                          color: Colors.amberAccent, size: 18),
                      onPressed: () => _run(() async {
                        await ApiService.adminUpdateUser(u['id'], unlock: true);
                        return '${u['username']} unlocked';
                      }),
                    ),
                ])),
              ]);
            }).toList(),
          ),
        ),
      ),
    );
  }
}

class _CreateUserDialog extends StatefulWidget {
  const _CreateUserDialog();
  @override
  State<_CreateUserDialog> createState() => _CreateUserDialogState();
}

class _CreateUserDialogState extends State<_CreateUserDialog> {
  final _username = TextEditingController();
  final _password = TextEditingController();
  String _role = 'analyst';
  String? _error;
  bool _saving = false;

  @override
  void dispose() {
    _username.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await ApiService.adminCreateUser(
          _username.text.trim(), _password.text, _role);
      if (mounted) Navigator.pop(context, true);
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
      backgroundColor: _panel,
      title: const Text('New User'),
      content: SizedBox(
        width: 360,
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          TextField(
            controller: _username,
            autofocus: true,
            decoration: const InputDecoration(labelText: 'Username'),
          ),
          TextField(
            controller: _password,
            obscureText: true,
            decoration: InputDecoration(
                labelText: 'Password',
                helperText: ApiService.passwordRule,
                helperMaxLines: 2),
          ),
          const SizedBox(height: 12),
          DropdownButtonFormField<String>(
            initialValue: _role,
            dropdownColor: _panel,
            decoration: const InputDecoration(labelText: 'Role'),
            items: const [
              DropdownMenuItem(value: 'analyst', child: Text('Analyst')),
              DropdownMenuItem(value: 'admin', child: Text('Admin')),
            ],
            onChanged: (v) => setState(() => _role = v ?? 'analyst'),
          ),
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(top: 12),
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
            onPressed: _saving ? null : _save, child: const Text('Create')),
      ],
    );
  }
}
