import 'dart:convert';
import 'dart:typed_data';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';

// An error from the backend, carrying its "detail" message and HTTP status
// (e.g. 422 when an edited rule doesn't compile).
class ApiException implements Exception {
  final String message;
  final int statusCode;
  ApiException(this.message, this.statusCode);

  @override
  String toString() => message;
}

class ApiService {
  static const String baseUrl = 'http://127.0.0.1:8000';

  // Builds an exception from the server's "detail" message, so screens can
  // show e.g. "Unsupported file type" instead of raw JSON.
  static ApiException _error(http.Response response, String fallback) {
    try {
      final detail = jsonDecode(response.body)['detail'];
      if (detail is String && detail.isNotEmpty) {
        return ApiException(detail, response.statusCode);
      }
      if (detail is List && detail.isNotEmpty) {
        // FastAPI request validation errors
        return ApiException(
            detail.map((d) => d['msg'] ?? '$d').join('; '), response.statusCode);
      }
    } catch (_) {}
    return ApiException(
        '$fallback (HTTP ${response.statusCode})', response.statusCode);
  }

  static Future<Map<String, String>> _authHeaders({bool json = false}) async {
    final token = await getToken();
    return {
      'Authorization': 'Bearer $token',
      if (json) 'Content-Type': 'application/json',
    };
  }

  static Future<String?> getToken() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString('token');
  }

  static Future<void> saveToken(String token) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('token', token);
  }

  static Future<void> clearToken() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.remove('token');
    await prefs.remove('username');
    await prefs.remove('role');
  }

  static Future<Map<String, dynamic>> login(
      String username, String password) async {
    final response = await http.post(
      Uri.parse('$baseUrl/auth/login'),
      headers: {'Content-Type': 'application/x-www-form-urlencoded'},
      body: {'username': username, 'password': password},
    );
    if (response.statusCode == 200) {
      final data = jsonDecode(response.body);
      await saveToken(data['access_token']);
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString('username', data['username']);
      await prefs.setString('role', data['role']);
      return data;
    }
    throw _error(response, 'Login failed');
  }

  // The server's password rule (shown under new-password fields) and whether
  // self-registration is on. Updated from GET /auth/config; these defaults
  // match the server's and are used if it can't be reached.
  static String passwordRule =
      'Passwords need at least 12 characters and must not be a common password.';
  static bool registrationEnabled = true;

  static Future<void> loadAuthConfig() async {
    try {
      final response = await http.get(Uri.parse('$baseUrl/auth/config'));
      if (response.statusCode == 200) {
        final d = jsonDecode(response.body) as Map<String, dynamic>;
        passwordRule = '${d['password_rule'] ?? passwordRule}';
        registrationEnabled = d['registration_enabled'] != false;
      }
    } catch (_) {
      // keep the defaults; the server still enforces both rules
    }
  }

  static Future<Map<String, dynamic>> register(
      String username, String password) async {
    final response = await http.post(
      Uri.parse('$baseUrl/auth/register'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode({'username': username, 'password': password}),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Register failed');
  }

  static Future<Map<String, dynamic>> uploadArtifact(
      String filename, Uint8List bytes) async {
    final token = await getToken();
    final request = http.MultipartRequest(
      'POST',
      Uri.parse('$baseUrl/artifacts/upload'),
    );
    request.headers['Authorization'] = 'Bearer $token';
    request.files.add(
      http.MultipartFile.fromBytes('file', bytes, filename: filename),
    );
    final streamed = await request.send();
    final response = await http.Response.fromStream(streamed);
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Upload failed');
  }

  // Filters are optional: q (filename search), status ('draft'/'approved'),
  // generatedBy ('gemini'/'ollama'/'template'), dateFrom/dateTo (YYYY-MM-DD).
  static Future<List<dynamic>> getArtifacts({
    String? q,
    String? status,
    String? generatedBy,
    String? dateFrom,
    String? dateTo,
  }) async {
    final params = {
      if (q != null && q.isNotEmpty) 'q': q,
      if (status != null) 'status': status,
      if (generatedBy != null) 'generated_by': generatedBy,
      if (dateFrom != null) 'date_from': dateFrom,
      if (dateTo != null) 'date_to': dateTo,
    };
    final response = await http.get(
      Uri.parse('$baseUrl/artifacts').replace(queryParameters: params),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load artifacts');
  }

  // The text the pipeline used for an artifact: for a PDF the cleaned text
  // extracted from it (never the PDF itself).
  static Future<Map<String, dynamic>> getArtifactText(int artifactId) async {
    final response = await http.get(
      Uri.parse('$baseUrl/artifacts/$artifactId/text'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load the extracted text');
  }

  static Future<Map<String, dynamic>> getArtifactRule(int artifactId) async {
    final response = await http.get(
      Uri.parse('$baseUrl/artifacts/$artifactId/rule'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load rule');
  }

  // Saves an edit as a new version. Throws ApiException with statusCode 422
  // (and the YARA compiler error as message) if the rule doesn't compile.
  static Future<Map<String, dynamic>> editRule(
      int ruleId, String ruleText, String? changeNote) async {
    final response = await http.put(
      Uri.parse('$baseUrl/rules/$ruleId'),
      headers: await _authHeaders(json: true),
      body: jsonEncode({'rule_text': ruleText, 'change_note': changeNote}),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to save rule');
  }

  static Future<List<dynamic>> getRuleVersions(int ruleId) async {
    final response = await http.get(
      Uri.parse('$baseUrl/rules/$ruleId/versions'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load versions');
  }

  static Future<Map<String, dynamic>> getRuleVersion(
      int ruleId, int version) async {
    final response = await http.get(
      Uri.parse('$baseUrl/rules/$ruleId/versions/$version'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load version');
  }

  static Future<Map<String, dynamic>> restoreRuleVersion(
      int ruleId, int version) async {
    final response = await http.post(
      Uri.parse('$baseUrl/rules/$ruleId/versions/$version/restore'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to restore version');
  }

  // Approves the current version: the analyst confirms they reviewed the
  // automated checklist and justifies every WARN row (row id -> text).
  static Future<Map<String, dynamic>> approveRule(
      int ruleId, bool reviewed, Map<String, String> justifications) async {
    final response = await http.post(
      Uri.parse('$baseUrl/rules/$ruleId/approve'),
      headers: await _authHeaders(json: true),
      body: jsonEncode({'reviewed': reviewed, 'justifications': justifications}),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to approve rule');
  }

  // The latest static validation report and automated checklist for a rule
  // ('kali_lab': the latest Environment 1: Kali analysis lab result, or null;
  // 'ubuntu_siem': the latest Environment 2: Ubuntu SIEM (Wazuh) result, or null).
  static Future<Map<String, dynamic>?> getRuleValidation(int ruleId) async {
    final response = await http.get(
      Uri.parse('$baseUrl/rules/$ruleId/validation'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    if (response.statusCode == 404) return null;   // not validated yet
    throw _error(response, 'Failed to load the validation');
  }

  // Re-runs the analysis and static validation on the rule's current version.
  static Future<Map<String, dynamic>> validateRule(int ruleId) async {
    final response = await http.post(
      Uri.parse('$baseUrl/rules/$ruleId/validate')
          .replace(queryParameters: {'environment': 'static'}),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to re-validate the rule');
  }

  // Whether this user can use each test lab right now: 'kali' (Environment 1:
  // Kali analysis lab) and 'siem' (Environment 2: Ubuntu SIEM (Wazuh)). Any
  // problem counts as "no": the labs are optional, so the UI just hides the
  // buttons. The server never says where a lab is.
  static Future<Map<String, bool>> labAccess() async {
    try {
      final response = await http.get(
        Uri.parse('$baseUrl/lab/status'),
        headers: await _authHeaders(),
      );
      if (response.statusCode != 200) return {'kali': false, 'siem': false};
      final body = jsonDecode(response.body) as Map<String, dynamic>;
      final siem = body['ubuntu_siem'] as Map<String, dynamic>?;
      return {'kali': body['can_use'] == true, 'siem': siem?['can_use'] == true};
    } catch (_) {
      return {'kali': false, 'siem': false};
    }
  }

  static Future<bool> canUseLab() async => (await labAccess())['kali'] == true;

  // Environment 2: Ubuntu SIEM (Wazuh): deploys an APPROVED rule to the Wazuh
  // manager, drops harmless test files (match / near-miss / clean) into the
  // monitored folder, reads the alerts back and re-runs static validation.
  // Takes about a minute. 403 when the lab is off or not for this user,
  // 409 when the rule is not approved, 503 when the VM can't be reached.
  static Future<Map<String, dynamic>> deployToSiem(int ruleId) async {
    final response = await http.post(
      Uri.parse('$baseUrl/rules/$ruleId/deploy'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to deploy the rule to the Ubuntu SIEM');
  }

  // Scans the rule in Environment 1: Kali analysis lab against the labelled
  // dataset (the family's samples, other families and clean files), then
  // re-runs static validation. 403 when the lab is off or not for this user,
  // 503 when it is unreachable.
  static Future<Map<String, dynamic>> validateRuleInKaliLab(int ruleId,
      {String? family}) async {
    final query = {
      'environment': 'kali-lab',
      if (family != null && family.isNotEmpty) 'family': family,
    };
    final response = await http.post(
      Uri.parse('$baseUrl/rules/$ruleId/validate').replace(queryParameters: query),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to test the rule in the Kali analysis lab');
  }

  // Strength analysis of a rule: strings (kind, tier, threat-intel verdict,
  // benign hits), target family/type, ATT&CK mapping, FP risk, benign scan.
  static Future<Map<String, dynamic>> getRuleIntel(int ruleId) async {
    final response = await http.get(
      Uri.parse('$baseUrl/rules/$ruleId/intel'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load rule strength');
  }

  // Re-runs the threat-intel lookups (not from the cache) and the analysis.
  static Future<Map<String, dynamic>> refreshRuleIntel(int ruleId) async {
    final response = await http.post(
      Uri.parse('$baseUrl/rules/$ruleId/intel/refresh'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to refresh threat intel');
  }

  // Returns the .yar file name (from Content-Disposition) and its bytes.
  static Future<({String filename, Uint8List bytes})> exportRule(
      int ruleId) async {
    final response = await http.get(
      Uri.parse('$baseUrl/rules/$ruleId/export'),
      headers: await _authHeaders(),
    );
    if (response.statusCode != 200) {
      throw _error(response, 'Failed to export rule');
    }
    final disposition = response.headers['content-disposition'] ?? '';
    final match = RegExp(r'filename="?([^";]+)"?').firstMatch(disposition);
    return (
      filename: match?.group(1) ?? 'smartyara_rule_$ruleId.yar',
      bytes: response.bodyBytes,
    );
  }

  // The current user as the server sees it (role and status come from the
  // DB, so this is how the UI learns about a role change).
  static Future<Map<String, dynamic>> getMe() async {
    final response = await http.get(
      Uri.parse('$baseUrl/auth/me'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) {
      final me = jsonDecode(response.body);
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString('role', me['role'] ?? 'analyst');
      return me;
    }
    throw _error(response, 'Failed to load your account');
  }

  // Changes your own password. The server signs out every other session and
  // returns a new token for this one, which is saved here.
  static Future<String> changePassword(
      String currentPassword, String newPassword) async {
    final response = await http.post(
      Uri.parse('$baseUrl/auth/change-password'),
      headers: await _authHeaders(json: true),
      body: jsonEncode(
          {'current_password': currentPassword, 'new_password': newPassword}),
    );
    if (response.statusCode == 200) {
      final data = jsonDecode(response.body);
      await saveToken(data['access_token']);
      return data['message'] ?? 'Password changed';
    }
    throw _error(response, 'Failed to change password');
  }

  static Future<String> getRole() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString('role') ?? 'analyst';
  }

  // ── Admin (the server returns 403 for analysts) ──────────────────────────
  static Future<List<dynamic>> adminListUsers() async {
    final response = await http.get(
      Uri.parse('$baseUrl/admin/users'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load users');
  }

  static Future<Map<String, dynamic>> adminCreateUser(
      String username, String password, String role) async {
    final response = await http.post(
      Uri.parse('$baseUrl/admin/users'),
      headers: await _authHeaders(json: true),
      body: jsonEncode(
          {'username': username, 'password': password, 'role': role}),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to create user');
  }

  // Any of role, isActive, unlock may be given.
  static Future<Map<String, dynamic>> adminUpdateUser(int userId,
      {String? role, bool? isActive, bool? unlock}) async {
    final response = await http.patch(
      Uri.parse('$baseUrl/admin/users/$userId'),
      headers: await _authHeaders(json: true),
      body: jsonEncode({
        if (role != null) 'role': role,
        if (isActive != null) 'is_active': isActive,
        if (unlock != null) 'unlock': unlock,
      }),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to update user');
  }

  static Future<String> adminResetPassword(
      int userId, String newPassword) async {
    final response = await http.post(
      Uri.parse('$baseUrl/admin/users/$userId/reset-password'),
      headers: await _authHeaders(json: true),
      body: jsonEncode({'new_password': newPassword}),
    );
    if (response.statusCode == 200) {
      return jsonDecode(response.body)['message'] ?? 'Password reset';
    }
    throw _error(response, 'Failed to reset password');
  }

  // Filters are optional: user (exact username), action, dateFrom/dateTo
  // (YYYY-MM-DD). Returns {total, limit, offset, items, actions}.
  static Future<Map<String, dynamic>> adminGetAuditLogs({
    String? user,
    String? action,
    String? dateFrom,
    String? dateTo,
    int limit = 50,
    int offset = 0,
  }) async {
    final params = {
      if (user != null && user.isNotEmpty) 'user': user,
      if (action != null) 'action': action,
      if (dateFrom != null) 'date_from': dateFrom,
      if (dateTo != null) 'date_to': dateTo,
      'limit': '$limit',
      'offset': '$offset',
    };
    final response = await http.get(
      Uri.parse('$baseUrl/admin/audit-logs').replace(queryParameters: params),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load audit log');
  }

  static Future<Map<String, dynamic>> adminVerifyAuditLogs() async {
    final response = await http.get(
      Uri.parse('$baseUrl/admin/audit-logs/verify'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to verify audit log');
  }

  static Future<Map<String, dynamic>> getDashboardStats() async {
    final response = await http.get(
      Uri.parse('$baseUrl/dashboard/stats'),
      headers: await _authHeaders(),
    );
    if (response.statusCode == 200) return jsonDecode(response.body);
    throw _error(response, 'Failed to load stats');
  }
}
