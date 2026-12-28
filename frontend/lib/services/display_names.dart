// Plain names for values the API sends as codes. Display only: the codes
// themselves (API fields, stored values) are never changed.

String targetTypeName(dynamic t) => switch ('$t') {
      'windows_pe' => 'Windows program',
      'linux_elf' => 'Linux program',
      'script' => 'Script',
      'document' => 'Document',
      'ransom_note' => 'Ransom note',
      'memory' => 'Memory image',
      'unknown' || 'null' => 'Unknown',
      _ => '$t',
    };

String stringKindName(dynamic k) => switch ('$k') {
      'hash' => 'File hash',
      'domain' => 'Domain',
      'ip' => 'IP address',
      'url' => 'URL',
      'email' => 'Email address',
      'file_name' => 'File name',
      'file_path' => 'File path',
      'registry_key' => 'Registry key',
      'mutex' => 'Mutex',
      'guid' => 'GUID',
      'file_extension' => 'File extension',
      'ransom_note_text' => 'Ransom-note text',
      'command_line' => 'Command line',
      'api_name' => 'Windows API name',
      'generic_text' => 'Text',
      _ => '$k'.replaceAll('_', ' '),
    };

String verdictName(dynamic v) => switch ('$v') {
      'verified_family' => 'Verified for this family',
      'verified_other_family' => 'Linked to another family',
      'malicious_unattributed' => 'Known malicious',
      'known_benign' => 'Known legitimate',
      'not_applicable' => 'Not applicable',
      'unknown' => 'Unknown',
      'null' => '-',
      _ => '$v'.replaceAll('_', ' '),
    };

/// NLP mode stored on the artifact (spacy | regex | spacy+gcp).
String nlpModeName(String? v) => switch (v) {
      'spacy' => 'spaCy',
      'regex' => 'pattern (regex) only, spaCy not available',
      'spacy+gcp' => 'spaCy + Google Cloud NLP',
      null || 'null' => '-',
      _ => '$v',
    };
