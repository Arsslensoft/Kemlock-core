@TestOn('vm')
library;

// Who may use, export and change a passkey of a shared space (docs/space-passkeys.md): any confirmed member with access, read-only and
// hidden-password members included, while the policy `noPasskeyUse` is off; the key itself only to a member who can see passwords,
// while exports are allowed. A device that can't tell answers no.
import 'package:kemlock_core/features/spaces/space_passkey_access.dart';
import 'package:kemlock_core/features/spaces/space_state.dart';
import 'package:test/test.dart';

import 'chain_kit.dart';

void main() {
  final space = uuid(0x5a);
  final alice = Person(1); // Owner
  final bob = Person(2); // Member, edit on everyone
  final erin = Person(3); // Member, view on everyone
  final gus = Person(4); // Member, view-hide-passwords on everyone
  final frank = Person(5); // Member, invited and never confirmed
  final stranger = Person(6);
  final everyone = uuid(0xe0);
  const spaceKey = KeyRef.space();
  final everyoneKey = KeyRef.collection(everyone);

  ChainBuilder base() => ChainBuilder(space)
    ..create(alice)
    ..invite(alice, bob, grants: {everyone: CollectionPermission.edit})
    ..confirm(alice, bob)
    ..seal(alice, [spaceKey, everyoneKey])
    ..invite(alice, erin, grants: {everyone: CollectionPermission.view})
    ..confirm(alice, erin)
    ..seal(alice, [spaceKey, everyoneKey])
    ..invite(alice, gus, grants: {everyone: CollectionPermission.viewHidePasswords})
    ..confirm(alice, gus)
    ..seal(alice, [spaceKey, everyoneKey])
    ..invite(alice, frank, grants: {everyone: CollectionPermission.view});

  late SpaceState open;
  late SpaceState closed;

  setUp(() {
    open = base().state;
    closed = (base()..policies(alice, {'noPasskeyUse': true})).state;
  });

  test('the policy is on by default: members may use shared passkeys', () {
    expect(open.policies['noPasskeyUse'], isFalse);
    expect(spaceAllowsPasskeyUse(open), isTrue);
    expect(spaceAllowsPasskeyUse(closed), isFalse);
  });

  test('read-only members and members whose passwords are hidden may use a passkey; so may an editor', () {
    for (final member in [bob, erin, gus]) {
      expect(mayUseSpacePasskey(open, member.id, everyone), isTrue, reason: member.id);
    }
  });

  test('an invited member, someone outside and a member with no grant of the collection may not', () {
    expect(mayUseSpacePasskey(open, frank.id, everyone), isFalse);
    expect(mayUseSpacePasskey(open, stranger.id, everyone), isFalse);
    // Erin holds a grant of the first collection only
    expect(mayUseSpacePasskey(open, erin.id, uuid(0xe1)), isFalse);
    // The Owner made the first collection, so holds a grant of it
    expect(mayUseSpacePasskey(open, alice.id, everyone), isTrue);
  });

  test('with the policy off nobody uses it, the Owner and editors included', () {
    for (final member in [alice, bob, erin, gus]) {
      expect(mayUseSpacePasskey(closed, member.id, everyone), isFalse, reason: member.id);
    }
  });

  test('without a verified chain nobody may use it', () {
    expect(spaceAllowsPasskeyUse(null), isFalse);
    expect(mayUseSpacePasskey(null, bob.id, everyone), isFalse);
    expect(mayExportSpacePasskeyKey(null, bob.id, everyone), isFalse);
    expect(mayEditSpacePasskey(null, bob.id, everyone), isFalse);
  });

  test('an item whose collection is not known is usable by a member who holds a collection, as passwords are hidden by the same rule', () {
    expect(mayUseSpacePasskey(open, bob.id, null), isTrue);
    expect(mayUseSpacePasskey(open, stranger.id, null), isFalse);
  });

  test('the key goes only to a member who sees passwords, while the space allows exports', () {
    expect(mayExportSpacePasskeyKey(open, bob.id, everyone), isTrue);
    expect(mayExportSpacePasskeyKey(open, erin.id, everyone), isTrue);
    expect(mayExportSpacePasskeyKey(open, gus.id, everyone), isFalse, reason: 'their grant hides passwords');
    expect(mayExportSpacePasskeyKey(closed, bob.id, everyone), isFalse, reason: 'the policy closes the passkey');
    final noExport = (base()..policies(alice, {'disableExport': true})).state;
    expect(mayExportSpacePasskeyKey(noExport, bob.id, everyone), isFalse);
    expect(mayUseSpacePasskey(noExport, bob.id, everyone), isTrue, reason: 'signing in is no export');
  });

  test('only a member with edit or manage on the collection changes a passkey', () {
    expect(mayEditSpacePasskey(open, bob.id, everyone), isTrue);
    expect(mayEditSpacePasskey(open, erin.id, everyone), isFalse);
    expect(mayEditSpacePasskey(open, gus.id, everyone), isFalse);
    expect(mayEditSpacePasskey(open, frank.id, everyone), isFalse);
    expect(mayEditSpacePasskey(open, bob.id, null), isFalse);
  });
}
