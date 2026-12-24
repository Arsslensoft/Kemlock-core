/// The Trash: what moving an item to it, taking it back, deleting it for good, emptying it and the automatic purge do to a vault's
/// items (docs/trash.md). The functions are pure: they take the vault's lists and return the lists as they become, so the app's
/// controller and the browser extension's core both use them on what they hold in memory, and [VaultTrash] applies them to the
/// vault store.
///
/// An item is in the Trash while its body holds a `trashedAt`; the Klavidor Server web vault writes and reads the same field. A
/// trash, a restore and a delete are each an ordinary change of the item, as sync sees it: the copy changed last wins.
library;

import '../models/backup_service.dart';
import '../models/contact.dart';
import '../models/identity.dart';
import '../models/key_account.dart';
import '../models/login.dart';
import '../models/otp_account.dart';
import '../models/passkey.dart';
import '../models/payment_card.dart';
import '../models/secure_note.dart';
import '../models/trash.dart';
import '../models/vault_entry.dart';
import '../models/vault_file.dart';
import '../models/vault_key.dart';
import 'vault_store.dart';

/// The kinds of item the Trash holds: every kind that syncs as an item and that the person can delete. Backup codes, contacts and
/// the accounts kept on a security key are not in the Trash: deleting one is final, as before.
enum TrashKind { login, card, identity, note, key, passkey, file, code }

const _dayMs = 24 * 60 * 60 * 1000;

/// One item in the Trash, as the Trash page lists it.
class TrashEntry {
  const TrashEntry({required this.kind, required this.entry, required this.name, required this.trashedAt});

  final TrashKind kind;

  /// The item itself.
  final VaultEntry<Object?> entry;

  /// What the item is called in the list.
  final String name;

  /// Epoch ms the item was moved to the Trash.
  final int trashedAt;

  String get id => entry.id;

  /// The shared space the item is in; null for the vault's own.
  String? get spaceId => entry.spaceId;

  /// Epoch ms the item is deleted for good.
  int get purgeAt => trashedAt + trashRetentionMs;

  /// Whole days left before the item is deleted for good, [now] being epoch ms: 30 for an item just trashed, 0 on the last day
  /// and after.
  int daysLeft(int now) => ((purgeAt - now) / _dayMs).ceil().clamp(0, trashDays);
}

/// What a change of the Trash did: the ids of the items it moved to or from the Trash ([changed]) and those it deleted ([removed]).
class TrashChange {
  const TrashChange({required this.lists, this.changed = const {}, this.removed = const {}, this.removedAt = const {}});

  /// The lists after the change.
  final TrashLists lists;
  final Set<String> changed;
  final Set<String> removed;

  /// When each of [removed] last changed, which for an item in the Trash is when it was moved there: the time to date its deletion
  /// at, so an item another device restored since (a later change) outlives it. Dating it now would delete the restore.
  final Map<String, int> removedAt;

  bool get isEmpty => changed.isEmpty && removed.isEmpty;
}

/// The lists of items that can be in the Trash.
class TrashLists {
  const TrashLists({
    this.logins = const [],
    this.cards = const [],
    this.identities = const [],
    this.notes = const [],
    this.keys = const [],
    this.passkeys = const [],
    this.files = const [],
    this.accounts = const [],
    this.backupServices = const [],
    this.contacts = const [],
    this.keyAccounts = const [],
  });

  final List<Login> logins;
  final List<PaymentCard> cards;
  final List<Identity> identities;
  final List<SecureNote> notes;
  final List<VaultKey> keys;
  final List<Passkey> passkeys;
  final List<VaultFile> files;

  /// The one-time-code accounts, which the web vault and the apps call codes.
  final List<OtpAccount> accounts;

  /// The kinds the web vault can trash that this version's Trash page does not list: services with backup codes, contacts and the
  /// accounts kept on a security key. They are left out of every live list ([liveItems]), taken out of the Trash by [restore], and
  /// deleted by [deleteForever], [emptyTrash] and [purgeExpired], but are not in [entries] or [count].
  final List<BackupService> backupServices;
  final List<Contact> contacts;
  final List<KeyAccount> keyAccounts;

  /// Every item in the Trash, most recently trashed first.
  List<TrashEntry> get entries =>
      [
        for (final item in logins)
          if (item.trashedAt case final at?) TrashEntry(kind: TrashKind.login, entry: item, name: item.name, trashedAt: at),
        for (final item in cards)
          if (item.trashedAt case final at?) TrashEntry(kind: TrashKind.card, entry: item, name: item.name, trashedAt: at),
        for (final item in identities)
          if (item.trashedAt case final at?) TrashEntry(kind: TrashKind.identity, entry: item, name: item.name, trashedAt: at),
        for (final item in notes)
          if (item.trashedAt case final at?) TrashEntry(kind: TrashKind.note, entry: item, name: item.title, trashedAt: at),
        for (final item in keys)
          if (item.trashedAt case final at?) TrashEntry(kind: TrashKind.key, entry: item, name: item.name, trashedAt: at),
        for (final item in passkeys)
          if (item.trashedAt case final at?) TrashEntry(kind: TrashKind.passkey, entry: item, name: item.displayName, trashedAt: at),
        for (final item in files)
          if (item.trashedAt case final at?) TrashEntry(kind: TrashKind.file, entry: item, name: item.name, trashedAt: at),
        for (final item in accounts)
          if (item.trashedAt case final at?) TrashEntry(kind: TrashKind.code, entry: item, name: codeName(item), trashedAt: at),
      ]..sort((a, b) {
        final byTime = b.trashedAt.compareTo(a.trashedAt);
        return byTime != 0 ? byTime : a.id.compareTo(b.id);
      });

  /// How many items are in the Trash.
  int get count => entries.length;

  /// The ids of the items that are in the Trash.
  Set<String> get trashedIds => {for (final entry in entries) entry.id};

  /// [ids] moved to the Trash [now] (epoch ms); an item already there, or not in the lists, is left as it is.
  TrashChange trash(Iterable<String> ids, int now) => _run(_Mode.trash, ids.toSet(), now);

  /// [ids] taken out of the Trash [now]; a live item is left as it is.
  TrashChange restore(Iterable<String> ids, int now) => _run(_Mode.restore, ids.toSet(), now);

  /// The items of [ids] that are in the Trash, deleted for good. A live item is never deleted by this: it goes to the Trash first.
  TrashChange deleteForever(Iterable<String> ids) => _run(_Mode.delete, ids.toSet(), 0);

  /// Every item in the Trash, deleted for good.
  TrashChange emptyTrash() => _run(_Mode.empty, null, 0);

  /// Every item trashed [trashDays] days or more before [now] (epoch ms), deleted for good: what the apps run on unlock and after a
  /// sync, since the server never opens an item to see its date.
  ///
  /// Nothing is deleted when [now] is before the last change of any item: a clock set back, or wrong, would delete what is not due.
  TrashChange purgeExpired(int now) => now < _newestChange ? TrashChange(lists: this) : _run(_Mode.purge, null, now);

  /// Epoch ms of the latest change of any item the lists hold; 0 when there are none.
  int get _newestChange {
    var newest = 0;
    for (final items in <List<VaultEntry<Object?>>>[
      logins,
      cards,
      identities,
      notes,
      keys,
      passkeys,
      files,
      accounts,
      backupServices,
      contacts,
      keyAccounts,
    ]) {
      for (final item in items) {
        if (item.changedAt > newest) newest = item.changedAt;
      }
    }
    return newest;
  }

  TrashChange _run(_Mode mode, Set<String>? ids, int now) {
    final changed = <String>{};
    final removed = <String>{};
    final removedAt = <String, int>{};
    List<T> apply<T extends Trashable<T>>(List<T> items) {
      var touched = false;
      final next = <T>[];
      for (final item in items) {
        final picked = ids == null || ids.contains(item.id);
        final gone = switch (mode) {
          _Mode.delete => picked && item.isTrashed,
          _Mode.empty => item.isTrashed,
          _Mode.purge => item.purgeDue(now),
          _ => false,
        };
        if (gone) {
          removed.add(item.id);
          removedAt[item.id] = item.changedAt;
          touched = true;
          continue;
        }
        final T? replacement = switch (mode) {
          _Mode.trash when picked && !item.isTrashed => item.movedToTrash(now),
          _Mode.restore when picked && item.isTrashed => item.restoredFromTrash(now),
          _ => null,
        };
        if (replacement == null) {
          next.add(item);
        } else {
          changed.add(item.id);
          touched = true;
          next.add(replacement);
        }
      }
      // A list nothing touched comes back as the same object
      return touched ? next : items;
    }

    final lists = TrashLists(
      logins: apply(logins),
      cards: apply(cards),
      identities: apply(identities),
      notes: apply(notes),
      keys: apply(keys),
      passkeys: apply(passkeys),
      files: apply(files),
      accounts: apply(accounts),
      backupServices: apply(backupServices),
      contacts: apply(contacts),
      keyAccounts: apply(keyAccounts),
    );
    return TrashChange(lists: lists, changed: changed, removed: removed, removedAt: removedAt);
  }
}

enum _Mode { trash, restore, delete, empty, purge }

/// How a code is named in the Trash: its issuer and label, as the code list shows it.
String codeName(OtpAccount account) => [account.issuer, account.label].where((part) => part.isNotEmpty).join(' · ');

/// The Trash on the vault store: the same operations on what the active vault holds, saved in place. Each returns what changed, so
/// the caller can tell sync and refresh what it shows. [now] is epoch ms, the current time by default.
extension VaultTrash on VaultStore {
  /// The active vault's items that can be in the Trash, live and trashed.
  Future<TrashLists> loadTrash(VaultSession session) async => TrashLists(
    logins: await loadLogins(session),
    cards: await loadCards(session),
    identities: await loadIdentities(session),
    notes: await loadNotes(session),
    keys: await loadKeys(session),
    passkeys: await loadPasskeys(session),
    files: await loadFiles(session),
    accounts: await loadAccounts(session),
    backupServices: await loadBackupServices(session),
    contacts: await loadContacts(session),
    keyAccounts: await loadKeyAccounts(session),
  );

  /// Saves each list of [after] that is not [before]'s own list, so a change of one kind rewrites that kind alone.
  Future<void> _saveTrash(TrashLists before, TrashLists after, VaultSession session) async {
    if (!identical(before.logins, after.logins)) await saveLogins(after.logins, session);
    if (!identical(before.cards, after.cards)) await saveCards(after.cards, session);
    if (!identical(before.identities, after.identities)) await saveIdentities(after.identities, session);
    if (!identical(before.notes, after.notes)) await saveNotes(after.notes, session);
    if (!identical(before.keys, after.keys)) await saveKeys(after.keys, session);
    if (!identical(before.passkeys, after.passkeys)) await savePasskeys(after.passkeys, session);
    if (!identical(before.files, after.files)) await saveFiles(after.files, session);
    if (!identical(before.accounts, after.accounts)) await saveAccounts(after.accounts, session);
    if (!identical(before.backupServices, after.backupServices)) await saveBackupServices(after.backupServices, session);
    if (!identical(before.contacts, after.contacts)) await saveContacts(after.contacts, session);
    if (!identical(before.keyAccounts, after.keyAccounts)) await saveKeyAccounts(after.keyAccounts, session);
  }

  Future<TrashChange> _changeTrash(VaultSession session, TrashChange Function(TrashLists lists) change) async {
    final before = await loadTrash(session);
    final result = change(before);
    if (!result.isEmpty) await _saveTrash(before, result.lists, session);
    return result;
  }

  /// Moves the items of [ids] to the Trash.
  Future<TrashChange> trashItems(VaultSession session, Iterable<String> ids, {int? now}) =>
      _changeTrash(session, (lists) => lists.trash(ids, now ?? DateTime.now().millisecondsSinceEpoch));

  /// Takes the items of [ids] out of the Trash.
  Future<TrashChange> restoreItems(VaultSession session, Iterable<String> ids, {int? now}) =>
      _changeTrash(session, (lists) => lists.restore(ids, now ?? DateTime.now().millisecondsSinceEpoch));

  /// Deletes the items of [ids] that are in the Trash for good.
  Future<TrashChange> deleteItemsForever(VaultSession session, Iterable<String> ids) =>
      _changeTrash(session, (lists) => lists.deleteForever(ids));

  /// Deletes everything in the Trash for good.
  Future<TrashChange> emptyTrash(VaultSession session) => _changeTrash(session, (lists) => lists.emptyTrash());

  /// Deletes the items trashed [trashDays] days or more ago: run it when the vault opens and after each sync.
  Future<TrashChange> purgeExpiredTrash(VaultSession session, {int? now}) =>
      _changeTrash(session, (lists) => lists.purgeExpired(now ?? DateTime.now().millisecondsSinceEpoch));
}
