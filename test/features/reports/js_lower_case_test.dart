// Pure Dart: the cases are what a JavaScript engine's `toLowerCase` gives (checked against Node), so this runs on the VM and in the
// browser build alike.
import 'package:kemlock_core/features/reports/strength/js_lower_case.dart';
import 'package:test/test.dart';

String _s(List<int> points) => String.fromCharCodes(points);

void main() {
  test('ASCII is lower-cased, and every other ASCII character stays', () {
    expect(jsLowerCase('Hello, World 123 ~'), 'hello, world 123 ~');
    expect(jsLowerCase(''), '');
  });

  test('capital I with dot above is two code units, as in JavaScript', () {
    expect(jsLowerCase('İ'), 'i̇');
    expect(jsLowerCase('İ').length, 2);
    expect(jsLowerCase('Aİ'), 'ai̇');
    expect(jsLowerCase('İA'), 'i̇a');
  });

  test('a capital sigma at the end of a word is a final sigma', () {
    expect(jsLowerCase('ΑΣ'), 'ας');
    expect(jsLowerCase('ΑΣ.'), 'ας.');
    expect(jsLowerCase('ΑΣ Β'), 'ας β');
    expect(jsLowerCase('ΑΣ́'), 'ας́');
    expect(jsLowerCase('aΣΣ'), 'aσς');
  });

  test('a capital sigma is the ordinary sigma when no cased letter precedes it, or one follows it', () {
    expect(jsLowerCase('Σ'), 'σ');
    expect(jsLowerCase('ΣΑ'), 'σα');
    expect(jsLowerCase('ΑΣΑ'), 'ασα');
    expect(jsLowerCase("ΑΣ'Α"), "ασ'α");
    expect(jsLowerCase('ΑΣ́Α'), 'ασ́α');
    // A modifier letter is both cased and case-ignorable, and is skipped
    expect(jsLowerCase('ʰΣ'), 'ʰσ');
  });

  test('capitals of the supplementary planes are lower-cased', () {
    expect(jsLowerCase(_s([0x10400, 0x10427])), _s([0x10428, 0x1044f]));
    expect(jsLowerCase(_s([0x104b0])), _s([0x104d8]));
    expect(jsLowerCase(_s([0x10570])), _s([0x10597]));
    expect(jsLowerCase(_s([0x10c80])), _s([0x10cc0]));
    expect(jsLowerCase(_s([0x118a0])), _s([0x118c0]));
    expect(jsLowerCase(_s([0x16e40])), _s([0x16e60]));
    expect(jsLowerCase(_s([0x1e900])), _s([0x1e922]));
  });

  test('other characters outside ASCII follow the one-to-one mappings', () {
    expect(jsLowerCase('AbcÉŸ'), 'abcéÿ');
    expect(jsLowerCase('Ǆ'), 'ǆ');
    expect(jsLowerCase('ẞ'), 'ß');
    expect(jsLowerCase('Ა'), 'ა');
    expect(jsLowerCase('Ꭰ'), 'ꭰ');
    expect(jsLowerCase('K'), 'k');
    expect(jsLowerCase('Ω'), 'ω');
    expect(jsLowerCase('ßα中'), 'ßα中');
  });

  test('a lone surrogate is kept', () {
    expect(jsLowerCase('\ud800A'), '\ud800a');
  });
}
