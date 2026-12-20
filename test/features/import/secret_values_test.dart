@TestOn('vm')
library;

// A password, a PIN or a hidden field is imported exactly as it was written: the space at its ends is part of it.
import 'dart:convert';
import 'dart:io';

import 'package:kemlock_core/features/import/importers.dart';
import 'package:kemlock_core/features/import/password_managers.dart';
import 'package:kemlock_core/models/custom_field.dart';
import 'package:test/test.dart';

String _fixture(String name) => File('test/fixtures/import/managers/$name').readAsStringSync();

Future<ForeignImport> _read(ImportSource source, String text) {
  var next = 0;
  return readPasswordManager(source, text, newId: () => 'id-${next++}', now: 1000);
}

void main() {
  test('1Password keeps the space around a password and around a concealed field', () async {
    final export = jsonDecode(_fixture('onepassword-export.data.json')) as Map<String, Object?>;
    var text = jsonEncode(export);
    text = text.replaceFirst('"value":"pw-one"', '"value":" pw-one "').replaceFirst('"concealed":"abc-def"', '"concealed":" abc-def "');

    final login = (await _read(ImportSource.onePassword, text)).logins.single;

    expect(login.password, ' pw-one ');
    expect(login.fields.firstWhere((field) => field.name == 'Recovery key').value, ' abc-def ');
    expect(login.fields.firstWhere((field) => field.name == 'Recovery key').kind, CustomFieldKind.hidden);
    expect(login.fields.firstWhere((field) => field.name == 'Region').value, 'EU');
  });

  test('Enpass keeps the space around a password, and still trims a plain field', () async {
    final text = _fixture('enpass.json')
        .replaceFirst('"value": "pw-one"', '"value": " pw-one "')
        .replaceFirst('"value": "backup@example.com"', '"value": " backup@example.com "');

    final result = await _read(ImportSource.enpass, text);

    final login = result.logins.firstWhere((login) => login.name == 'Larkspur Mail');
    expect(login.password, ' pw-one ');
    expect(login.fields.firstWhere((field) => field.name == 'Recovery email').value, 'backup@example.com');
  });
}
