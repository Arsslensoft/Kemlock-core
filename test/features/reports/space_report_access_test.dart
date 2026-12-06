@TestOn('vm')
library;

// Who runs a space's report and over which items: a confirmed Owner or Admin, or a member with `manage` on a collection for that
// collection's items; and which of those items the person's grants hide the password of.
import 'package:kemlock_core/features/reports/space_report_access.dart';
import 'package:kemlock_core/features/spaces/space_state.dart';
import 'package:kemlock_core/features/spaces/space_types.dart';
import 'package:test/test.dart';

import '../spaces/chain_kit.dart';

void main() {
  final space = uuid(0x5a);
  final alice = Person(1); // Owner
  final bob = Person(2); // Member, edit on everyone, manage on finance
  final carol = Person(3); // Admin, and a grant on finance that hides passwords
  final dan = Person(4); // Custom, view on finance
  final erin = Person(5); // Member, view on everyone, view-hide-passwords on finance
  final frank = Person(6); // Admin, invited and never confirmed
  final stranger = Person(7);
  final everyone = uuid(0xe0);
  final finance = uuid(0xf1);
  const spaceKey = KeyRef.space();
  final everyoneKey = KeyRef.collection(everyone);

  late SpaceState state;

  setUp(() {
    state =
        (ChainBuilder(space)
              ..create(alice)
              ..invite(alice, bob, grants: {everyone: CollectionPermission.edit})
              ..confirm(alice, bob)
              ..seal(alice, [spaceKey, everyoneKey])
              ..invite(alice, carol, role: SpaceRole.admin)
              ..confirm(alice, carol)
              ..seal(alice, [spaceKey])
              ..invite(alice, dan, role: SpaceRole.custom, custom: [CustomPermission.manageUsers])
              ..confirm(alice, dan)
              ..seal(alice, [spaceKey])
              ..invite(alice, erin, grants: {everyone: CollectionPermission.view})
              ..confirm(alice, erin)
              ..seal(alice, [spaceKey, everyoneKey])
              ..collection(
                alice,
                finance,
                grants: {
                  'user:${bob.id}': CollectionPermission.manage,
                  'user:${carol.id}': CollectionPermission.viewHidePasswords,
                  'user:${dan.id}': CollectionPermission.view,
                  'user:${erin.id}': CollectionPermission.viewHidePasswords,
                },
              )
              ..invite(alice, frank, role: SpaceRole.admin))
            .state;
  });

  test('a confirmed Owner or Admin is a space admin, whatever they hold', () {
    expect(isSpaceAdmin(state, alice.id), isTrue);
    expect(isSpaceAdmin(state, carol.id), isTrue);
  });

  test('a Member, a Custom member, an invited Admin and someone outside are not', () {
    for (final person in [bob, dan, erin, frank, stranger]) {
      expect(isSpaceAdmin(state, person.id), isFalse, reason: person.id);
    }
  });

  test('an Owner or Admin manages every collection, and an item whose collection is not known', () {
    for (final admin in [alice, carol]) {
      expect(canManageCollection(state, admin.id, finance), isTrue);
      expect(canManageCollection(state, admin.id, everyone), isTrue);
      expect(canManageCollection(state, admin.id, null), isTrue);
    }
  });

  test('a member manages the collections they hold manage on, and no other', () {
    expect(canManageCollection(state, bob.id, finance), isTrue);
    expect(canManageCollection(state, bob.id, everyone), isFalse, reason: 'edit is not manage');
    expect(canManageCollection(state, bob.id, null), isFalse);
  });

  test('view, view-hide-passwords and no grant at all do not manage', () {
    expect(canManageCollection(state, dan.id, finance), isFalse);
    expect(canManageCollection(state, erin.id, finance), isFalse);
    expect(canManageCollection(state, erin.id, everyone), isFalse);
    expect(canManageCollection(state, stranger.id, finance), isFalse);
    expect(canManageCollection(state, frank.id, finance), isFalse);
  });

  test('the report runs for a manager of the space or of any one collection', () {
    expect(canRunSpaceReport(state, alice.id), isTrue);
    expect(canRunSpaceReport(state, carol.id), isTrue);
    expect(canRunSpaceReport(state, bob.id), isTrue);
    for (final person in [dan, erin, frank, stranger]) {
      expect(canRunSpaceReport(state, person.id), isFalse, reason: person.id);
    }
  });

  test('a collection hides passwords from a person only when they have access and every grant they hold hides them', () {
    expect(hidesPasswordsFrom(state, erin.id, finance), isTrue);
    expect(hidesPasswordsFrom(state, carol.id, finance), isTrue, reason: 'an Admin with a hiding grant is hidden from too');
    expect(hidesPasswordsFrom(state, erin.id, everyone), isFalse);
    expect(hidesPasswordsFrom(state, bob.id, finance), isFalse);
    expect(hidesPasswordsFrom(state, dan.id, finance), isFalse);
    expect(hidesPasswordsFrom(state, stranger.id, finance), isFalse, reason: 'no access, nothing to hide');
    expect(hidesPasswordsFrom(state, alice.id, null), isFalse);
  });

  group('the scope of a report', () {
    final collections = {'i1': finance, 'i2': everyone};
    const ids = ['i1', 'i2', 'i3'];

    test('an Owner covers every item, hiding nothing', () {
      final scope = spaceReportScope(state: state, member: alice.id, itemCollections: collections, itemIds: ids);
      expect(scope.itemIds, {'i1', 'i2', 'i3'});
      expect(scope.hiddenPasswordIds, isEmpty);
    });

    test('an Admin covers every item, and the passwords their grants hide are hidden', () {
      final scope = spaceReportScope(state: state, member: carol.id, itemCollections: collections, itemIds: ids);
      expect(scope.itemIds, {'i1', 'i2', 'i3'});
      expect(scope.hiddenPasswordIds, {'i1'});
    });

    test('a member with manage on one collection covers that collection\'s items only', () {
      final scope = spaceReportScope(state: state, member: bob.id, itemCollections: collections, itemIds: ids);
      expect(scope.itemIds, {'i1'});
      expect(scope.hiddenPasswordIds, isEmpty);
    });

    test('a member who manages nothing covers nothing, even where their passwords are hidden', () {
      for (final person in [dan, erin, stranger]) {
        final scope = spaceReportScope(state: state, member: person.id, itemCollections: collections, itemIds: ids);
        expect(scope.itemIds, isEmpty, reason: person.id);
        expect(scope.hiddenPasswordIds, isEmpty, reason: person.id);
      }
    });

    test('items the caller does not name are not covered', () {
      final scope = spaceReportScope(state: state, member: alice.id, itemCollections: collections, itemIds: const ['i2']);
      expect(scope.itemIds, {'i2'});
    });
  });
}
