@TestOn('vm')
library;

import 'package:kemlock_core/core/project_links.dart';
import 'package:test/test.dart';

void main() {
  test('points source links at the real Kemlock repository', () {
    expect(sourceRepository, 'https://github.com/Arsslensoft/Kemlock');
    expect(reproducibleBuildsPage, Uri.parse('https://github.com/Arsslensoft/Kemlock/blob/main/docs/reproducible-builds.md'));
    expect(supportPage, Uri.parse('https://github.com/Arsslensoft/Kemlock#support'));
  });
}
