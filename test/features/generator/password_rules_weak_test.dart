@TestOn('vm')
library;

// A page names its password rules, so rules that would leave a password easy to guess are not followed, and a custom set can't carry
// control or invisible characters.
import 'package:kemlock_core/features/generator/generator.dart';
import 'package:kemlock_core/features/generator/password_rules.dart';
import 'package:test/test.dart';

void main() {
  const choices = PasswordChoices();

  test('a rule that allows one character gives the plain plan, not a password of one character repeated', () {
    final rules = PasswordRules.parse('required: [x]; allowed: [x]; minlength: 20');

    final plan = passwordPlan(choices, rules);

    expect(plan.alphabet.length, greaterThan(40));
    expect(plan.length, 20);
    expect(plan.weak, isFalse);
    final password = generatePassword(SecureByteSource(), choices, rules);
    expect(password.split('').toSet().length, greaterThan(4));
  });

  test('a narrow set under a page\'s maxlength is the plain plan at that length, and weak when it is short', () {
    final rules = PasswordRules.parse('required: [x]; allowed: [x]; maxlength: 8');

    final plan = passwordPlan(choices, rules);

    expect(plan.alphabet.length, greaterThan(40));
    expect(plan.length, 8);
    expect(plan.weak, isTrue);
    expect(generatePassword(SecureByteSource(), choices, rules), hasLength(8));
  });

  test('a narrow rule is followed when the caller allows it', () {
    final rules = PasswordRules.parse('required: [x]; allowed: [x]; minlength: 20');

    final plan = passwordPlan(choices, rules, true);

    expect(plan.alphabet, 'x');
    expect(plan.weak, isTrue);
    expect(generatePassword(SecureByteSource(), choices, rules, true), 'x' * 20);
  });

  test('a page\'s maxlength is kept: at the default length, 8 characters of lower case are an 8 character password, and weak', () {
    final rules = PasswordRules.parse('required: lower; allowed: lower; maxlength: 8');

    final plan = passwordPlan(choices, rules);

    expect(plan.length, 8);
    expect(plan.alphabet, matches(RegExp(r'^[a-z]+$')));
    expect(plan.weak, isTrue);
  });

  test('a PIN rule gives a PIN of the length the page takes, weak, not a long mixed password', () {
    final rules = PasswordRules.parse('required: digit; allowed: digit; maxlength: 6');

    final plan = passwordPlan(choices, rules);

    expect(plan.length, 6);
    expect(plan.alphabet, matches(RegExp(r'^[0-9]+$')));
    expect(plan.weak, isTrue);
    expect(generatePassword(SecureByteSource(), choices, rules), matches(RegExp(r'^[0-9]{6}$')));
  });

  test('rules that still leave a strong password are followed, and are not weak', () {
    final lowercaseOnly = PasswordRules.parse('required: lower; allowed: lower; minlength: 20');
    final plan = passwordPlan(choices, lowercaseOnly);
    expect(plan.alphabet, matches(RegExp(r'^[a-z]+$')));
    expect(plan.length, 20);
    expect(plan.weak, isFalse);

    final limited = PasswordRules.parse('minlength: 8; maxlength: 16; required: lower; required: upper; required: digit');
    expect(passwordPlan(choices, limited).length, 16);
    expect(passwordPlan(choices).weak, isFalse);
  });

  test('a custom set drops control and invisible characters', () {
    final rules = PasswordRules.parse('required: [a\u0000\u0007b\u200bc\u007f\u00a0d\n]; required: lower');

    expect(rules.required.first, 'abcd');
  });

  test('a page whose minlength is past its own maxlength gets our own choices, as the shared generator cases have it', () {
    // test/fixtures/generator/cases.json, "rules that contradict each other": the Kotlin and Swift generators make the same password
    final rules = PasswordRules.parse('minlength: 30; maxlength: 12');

    final plan = passwordPlan(choices, rules);

    expect(plan.length, choices.length);
    expect(plan.weak, isFalse);
    expect(generatePassword(SecureByteSource(), choices, rules), hasLength(choices.length));
  });

  test('a maxlength is kept when the rules can not be met and the plain plan is given instead', () {
    // A page that takes only a space: none of our sets is left, so its rules can't be met, and its maximum is still the one a form
    // refuses a password over
    final rules = PasswordRules.parse('allowed: [ ]; maxlength: 12');

    final plan = passwordPlan(choices, rules);

    expect(plan.length, 12);
    expect(plan.alphabet.length, greaterThan(40), reason: 'the plain plan, not the page\'s one character');
    expect(generatePassword(SecureByteSource(), choices, rules), hasLength(12));
  });

  test('a maxlength under the number of our sets still gives a password of that length, weak', () {
    final rules = PasswordRules.parse('maxlength: 3');

    final plan = passwordPlan(choices, rules);

    expect(plan.length, 3);
    expect(plan.required, hasLength(3));
    expect(plan.weak, isTrue);
    expect(generatePassword(SecureByteSource(), choices, rules), hasLength(3));
  });

  test('a page that names no maxlength keeps the plain length when its rules can not be met', () {
    final rules = PasswordRules.parse('required: [x]; allowed: [x]; minlength: 20');

    expect(passwordPlan(choices, rules).length, 20);
    expect(passwordPlan(choices, PasswordRules.parse('maxlength: 64')).length, choices.length);
  });

  test('a narrow set under a maxlength smaller than the number of our sets still gives a password of that length', () {
    final rules = PasswordRules.parse('required: [ab]; allowed: [ab]; maxlength: 2');

    final plan = passwordPlan(choices, rules);

    expect(plan.length, 2);
    expect(plan.required, hasLength(2));
    expect(plan.weak, isTrue);
    expect(generatePassword(SecureByteSource(), choices, rules), hasLength(2));
  });

  test('a narrow set with a minimum above the maximum gets our own choices, as any page whose length rules contradict each other', () {
    final rules = PasswordRules.parse('required: [x]; allowed: [x]; minlength: 20; maxlength: 12');

    final plan = passwordPlan(choices, rules);
    expect(plan.length, choices.length);
    expect(plan.alphabet.length, greaterThan(40));
    expect(generatePassword(SecureByteSource(), choices, rules), hasLength(choices.length));
  });

  test('a narrow set under a maximum it can meet keeps the maximum', () {
    final rules = PasswordRules.parse('required: [x]; allowed: [x]; maxlength: 12');

    expect(passwordPlan(choices, rules).length, 12);
    expect(generatePassword(SecureByteSource(), choices, rules), hasLength(12));
  });

  test('minlength and maxlength outside 1..maxPasswordLength are ignored as absent, giving the default length', () {
    final huge = PasswordRules.parse('minlength: 100000000; maxlength: 100000000');
    expect((huge.minLength, huge.maxLength), (null, null));
    expect(passwordPlan(choices, huge).length, defaultPasswordLength);
    expect(generatePassword(SecureByteSource(), choices, huge), hasLength(defaultPasswordLength));

    final zero = PasswordRules.parse('minlength: 0; maxlength: -5');
    expect((zero.minLength, zero.maxLength), (null, null));
    expect(passwordPlan(choices, zero).length, defaultPasswordLength);

    final over = PasswordRules.parse('minlength: 65; maxlength: 16; required: lower');
    expect((over.minLength, over.maxLength), (null, 16));
    expect(passwordPlan(choices, over).length, 16);

    // Directly constructed rules outside the range are ignored the same way
    const direct = PasswordRules(minLength: 100000000, maxLength: 100000000);
    expect(passwordPlan(choices, direct).length, defaultPasswordLength);
    expect(generatePassword(SecureByteSource(), choices, direct), hasLength(defaultPasswordLength));

    // A direct rule whose minlength is still above maxlength falls back to the plain generator
    const inverted = PasswordRules(minLength: 30, maxLength: 12, allowed: lowerChars);
    final plan = passwordPlan(choices, inverted);
    expect(plan.length, defaultPasswordLength);
    expect(plan.alphabet.length, greaterThan(40));
  });
}
