@TestOn('vm')
library;

import 'package:kemlock_core/core/project_links.dart';
import 'package:test/test.dart';

void main() {
  test('points source links at the real Klavidor repository', () {
    expect(sourceRepository, 'https://github.com/Arsslensoft/Klavidor');
    expect(reproducibleBuildsPage, Uri.parse('https://github.com/Arsslensoft/Klavidor/blob/main/docs/reproducible-builds.md'));
    expect(supportPage, Uri.parse('https://github.com/Arsslensoft/Klavidor#support'));
    expect(donationPage, Uri.parse('https://github.com/sponsors/Arsslensoft'));
  });
}
