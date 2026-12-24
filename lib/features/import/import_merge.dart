import 'dart:convert';
import 'dart:math' show max;

import 'package:collection/collection.dart';

import '../../core/ids.dart';
import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/identity.dart';
import '../../models/item_history.dart' show keepingChange, versionsOf, withVersions;
import '../../models/item_link.dart';
import '../../models/json.dart' show unset;
import '../../models/key_account.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/passkey.dart';
import '../../models/payment_card.dart';
import '../../models/secure_note.dart';
import '../../models/trash.dart';
import '../../models/vault_entry.dart';
import '../../models/vault_file.dart';
import '../../models/vault_key.dart';
import '../../vault/vault_export.dart' show VaultExportPayload;
import '../contacts/contact_key_info.dart' show contactKeyInfo;
import '../duplicates/duplicate_normalise.dart';
import '../duplicates/duplicate_rules.dart';
import '../duplicates/duplicate_sites.dart';
import '../keys/key_bridge.dart' show keyIdentity;
import '../sync/kemlock/km_files.dart' show kmUnnamedFile;
import 'formats/cxf.dart' show CxfCuts;
import 'formats/import_extras.dart';
import 'importers.dart' show ForeignImport;

/// How an import meets what the vault holds.
enum ImportMode {
  /// Keep everything, and add what isn't there yet.
  merge,

  /// Put the import in place of the vault's accounts (and, usually, its backup services).
  replace,
}

/// Two entries are the same account when their secrets are: the decoded bytes, whatever the
/// issuer, the label or how the secret was typed. A secret is per account, so "Google" and
/// "google.com" with one secret are one (the duplicate cleaner plan, decision 3).
bool isSameAccount(OtpAccount a, OtpAccount b) => sameCode(a, b);

/// Whether [account] is in [current] already. An account in the Trash is not: the import brings it back.
bool isDuplicateAccount(OtpAccount account, List<OtpAccount> current) => liveItems(current).any((e) => isSameAccount(e, account));

/// The ids of [current] that stop an import adding an item: those of the live items, and an item in the Trash's only when the
/// import's own item of that id is in the Trash too (restoring it would bring back what the person deleted, and the import has
/// nothing newer). The vault's items in the Trash are otherwise not held: an import brings them back ([addingImported]).
Set<String> _heldIds<T extends Trashable<T>>(List<T> current, Iterable<T> incoming) {
  final trashed = {
    for (final item in incoming)
      if (item.isTrashed) item.id,
  };
  return {
    for (final item in current)
      if (!item.isTrashed || trashed.contains(item.id)) item.id,
  };
}

/// [current] with [added], the imported items the vault doesn't hold ([newLogins], [newNotes] and the others, which count only the
/// live items as held): each added item whose id an item in the Trash has takes that item's place, restoring it with the imported
/// content (stamped [at], epoch ms, the current time by default; the item's earlier versions stay, and the content it had goes
/// among them), and the rest follow. Without it an import could neither add an item under an id the Trash holds (two items would
/// share it) nor bring the item back.
List<T> addingImported<T extends Trashable<T>>(List<T> current, List<T> added, {int? at}) {
  final now = at ?? DateTime.now().millisecondsSinceEpoch;
  final incoming = {for (final item in added) item.id: item};
  final out = <T>[];
  for (final item in current) {
    final restored = item.isTrashed ? incoming.remove(item.id) : null;
    out.add(restored == null ? item : keepingChange(withVersions(restored, versionsOf(item)).stamped(now), item, at: now));
  }
  return [
    ...out,
    for (final item in added)
      if (incoming.containsKey(item.id)) item,
  ];
}

/// What an import holds, before it is merged into the vault.
class ImportPreview {
  const ImportPreview({
    required this.accounts,
    required this.backupServices,
    this.skipped = 0,
    this.passkeys = const [],
    this.keys = const [],
    this.notes = const [],
    this.keyAccounts = const [],
    this.contacts = const [],
    this.logins = const [],
    this.cards = const [],
    this.identities = const [],
    this.files = const [],
    this.skips = const [],
    this.notices = const [],
    this.units = const [],
    this.unitOf = const {},
    this.cuts,
  });

  /// What a foreign import holds as a preview, entries and remarks as they come.
  /// The caller has given the other importers' accounts and passkeys their ids.
  ImportPreview.ofForeign(ForeignImport result)
    : this(
        accounts: result.accounts,
        backupServices: const [],
        skipped: result.skipped,
        passkeys: result.passkeys,
        keys: result.keys,
        notes: result.notes,
        logins: result.logins,
        cards: result.cards,
        identities: result.identities,
        skips: result.skips,
        notices: result.notices,
        units: result.units,
        unitOf: result.unitOf,
        cuts: result.cuts,
      );

  /// A Klavidor export's contents as a preview.
  ImportPreview.of(VaultExportPayload payload)
    : this(
        accounts: payload.accounts,
        backupServices: payload.backupServices,
        keys: payload.keys,
        notes: payload.notes,
        passkeys: payload.passkeys,
        keyAccounts: payload.keyAccounts,
        contacts: payload.contacts,
        logins: payload.logins,
        cards: payload.cards,
        identities: payload.identities,
        files: payload.files,
      );

  /// This preview with [more] listed as left out as well.
  ImportPreview leavingOut(List<ImportSkip> more) => more.isEmpty
      ? this
      : ImportPreview(
          accounts: accounts,
          backupServices: backupServices,
          skipped: skipped + more.length,
          passkeys: passkeys,
          keys: keys,
          notes: notes,
          keyAccounts: keyAccounts,
          contacts: contacts,
          logins: logins,
          cards: cards,
          identities: identities,
          files: files,
          skips: [...skips, ...more],
          notices: notices,
          units: units,
          unitOf: unitOf,
          cuts: cuts,
        );

  /// The preview with whatever names an account of [accountIds] (the id it came with, to the id it is kept under, as
  /// [mergeImport] gives them) naming that one: each login's `accountId` and every item's links. The accounts and backup
  /// services come back from [mergeImport] with theirs done, so they are left as they are.
  ImportPreview relinked(Map<String, String> accountIds) => accountIds.isEmpty
      ? this
      : ImportPreview(
          accounts: accounts,
          backupServices: backupServices,
          skipped: skipped,
          passkeys: movedLinks(passkeys, accountIds),
          keys: movedLinks(keys, accountIds),
          notes: movedLinks(notes, accountIds),
          keyAccounts: movedLinks(keyAccounts, accountIds),
          contacts: movedLinks(contacts, accountIds),
          logins: movedLogins(logins, accountIds),
          cards: movedLinks(cards, accountIds),
          identities: movedLinks(identities, accountIds),
          files: movedLinks(files, accountIds),
          skips: skips,
          notices: notices,
          units: units,
          unitOf: unitOf,
          cuts: cuts,
        );

  /// The accounts kept on a security key, by name: "on your key, not in
  /// this file". Like passkeys, only ever added.
  final List<KeyAccount> keyAccounts;

  final List<OtpAccount> accounts;
  final List<BackupService> backupServices;

  /// Passkeys, keys and notes, which an import only ever adds, whatever its
  /// mode: replacing them would take sign-ins, keys and files away that the
  /// file may not give back.
  final List<Passkey> passkeys;
  final List<VaultKey> keys;
  final List<SecureNote> notes;

  /// Other people's public keys, which an import only ever adds too.
  final List<Contact> contacts;

  /// Logins, which an import only ever adds too (openspec: add-passwords).
  final List<Login> logins;

  /// Cards and identities, which an import only ever adds too.
  final List<PaymentCard> cards;
  final List<Identity> identities;

  /// File items, which an import only ever adds too. The attached files come beside them, as they do for notes.
  final List<VaultFile> files;

  /// Each credential and item a Credential Exchange payload held that
  /// Klavidor doesn't keep, with the reason; entries kept with a caveat; the
  /// places it asks about, and where each entry's id goes; what a limit cut.
  final List<ImportSkip> skips;
  final List<ImportNotice> notices;
  final List<ImportUnit> units;
  final Map<String, String> unitOf;
  final CxfCuts? cuts;

  /// How many keys, notes and passkeys it holds.
  int get items => keys.length + notes.length + passkeys.length;

  /// Entries in another app's backup that Klavidor can't represent.
  final int skipped;
}

final _linkId = RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');

/// [items] with each link that names an account of [accountIds] naming the one it is kept under. A link holds a UUID, so one
/// to an account kept under another kind of id stays as it was.
List<T> movedLinks<T extends VaultEntry<T>>(List<T> items, Map<String, String> accountIds) {
  final moved = {
    for (final MapEntry(:key, :value) in accountIds.entries)
      if (_linkId.hasMatch(value.toLowerCase())) key.toLowerCase(): value.toLowerCase(),
  };
  return [
    for (final item in items)
      item.links.any((link) => link.isReadable && moved.containsKey(link.key))
          ? item.withLinks([
              for (final link in item.links)
                if (moved[link.key] case final id? when link.isReadable) ItemLink(id, extra: link.extra) else link,
            ])
          : item,
  ];
}

/// [movedLinks] for logins, whose `accountId` follows too.
List<Login> movedLogins(List<Login> logins, Map<String, String> accountIds) => [
  for (final login in movedLinks(logins, accountIds))
    if (accountIds[login.accountId] case final id?) login.copyWith(accountId: id) else login,
];

/// Whether the vault's [services] hold [service] already: a list with its id or its set of codes.
bool _isHeldList(BackupService service, List<BackupService> services) => services.any((held) => sameBackupCodes(held, service));

/// How many accounts and services an import would add in [mode], as the
/// import dialogs counted them: every one when replacing, those not in the
/// vault yet when merging.
({int newAccounts, int duplicates, int newServices}) countImport(
  ImportPreview preview, {
  required List<OtpAccount> accounts,
  required List<BackupService> services,
  required ImportMode mode,
}) {
  final replace = mode == ImportMode.replace;
  // Two accounts of the import with one secret come in as one, as the merge adds them
  final secrets = <String>{};
  bool isNew(OtpAccount account) {
    if (isDuplicateAccount(account, accounts)) return false;
    final secret = codeSecret(account);
    return secret == null || secrets.add(secret);
  }

  final newAccounts = replace ? _replacing(preview.accounts, accounts).length : preview.accounts.where(isNew).length;
  final liveServices = liveItems(services);
  final newServices = replace
      ? _replacing(preview.backupServices, services).length
      : preview.backupServices.where((s) => !_isHeldList(s, liveServices)).length;
  return (newAccounts: newAccounts, duplicates: preview.accounts.length - newAccounts, newServices: newServices);
}

/// Whether a shared space holds [item]: it is its members', and replacing what one person has must not delete it for them all.
bool _isShared(Object item) => switch (item) {
  OtpAccount(:final spaceId) || BackupService(:final spaceId) => (spaceId ?? '').isNotEmpty,
  _ => false,
};

/// The entries of [incoming] that replacing [current] adds: all but those a space of [current] holds already, under their id.
List<T> _replacing<T extends VaultEntry<T>>(List<T> incoming, List<T> current) {
  final kept = {
    for (final item in current)
      if (_isShared(item)) item.id,
  };
  return [
    for (final item in incoming)
      if (!kept.contains(item.id)) item,
  ];
}

/// The vault's lists after the import: in [ImportMode.replace], the
/// import's accounts and services (the vault's own services when
/// [keepServices], as another app's backup holds none), after those of
/// shared spaces, which stay; in
/// [ImportMode.merge], the vault's entries followed by the imported ones it
/// doesn't have. Accounts match by their secret, so a held HOTP code takes
/// the import's counter when that is higher, and services by id or by the
/// same set of codes, whatever the service's name. An account of the import that the vault doesn't hold by its secret, but whose
/// id a live account of the vault has (an older export of a code that was re-keyed since), is added under a new id from [newId]
/// (a UUID by default), as [matchImport] does: two accounts must never share an id. `accountIds` says where each imported
/// account that isn't under its own id went (the new id, or the account it was folded into), for [ImportPreview.relinked] to
/// move what names it; the links of the accounts and services returned are moved already. Call [ImportPreview.relinked]
/// before [newLogins] and the others.
({List<OtpAccount> accounts, List<BackupService> backupServices, Map<String, String> accountIds}) mergeImport(
  ImportPreview preview, {
  required List<OtpAccount> accounts,
  required List<BackupService> services,
  required ImportMode mode,
  bool keepServices = false,
  String Function()? newId,
}) {
  if (mode == ImportMode.replace) {
    return (
      accounts: [...accounts.where(_isShared), ..._replacing(preview.accounts, accounts)],
      backupServices: keepServices ? services : [...services.where(_isShared), ..._replacing(preview.backupServices, services)],
      accountIds: const {},
    );
  }
  final held = [...accounts];
  final index = <String, int>{};
  for (var i = 0; i < held.length; i++) {
    // An account in the Trash is not held: the import brings it back
    if (held[i].isTrashed) continue;
    if (codeSecret(held[i]) case final secret?) {
      index.putIfAbsent(secret, () => i);
    }
  }
  final added = <OtpAccount>[];
  final liveIds = {for (final account in liveItems(accounts)) account.id};
  // Where each imported account ends up; the first with an id answers for that id
  final kept = <String, String>{};
  for (final account in preview.accounts) {
    final secret = codeSecret(account);
    final at = secret == null ? null : index[secret];
    if (at == null) {
      final entry = liveIds.contains(account.id) ? account.copyWith(id: (newId ?? newUuid)()) : account;
      liveIds.add(entry.id);
      if (secret != null) index[secret] = held.length + added.length;
      added.add(entry);
      kept.putIfAbsent(account.id, () => entry.id);
    } else {
      final list = at < held.length ? held : added;
      final i = at < held.length ? at : at - held.length;
      if (raisedCounter(list[i], account) case final counter?) {
        list[i] = list[i].copyWith(counter: counter);
      }
      kept.putIfAbsent(account.id, () => list[i].id);
    }
  }
  kept.removeWhere((from, to) => from == to);
  final liveServices = liveItems(services);
  return (
    accounts: addingImported(held, movedLinks(added, kept)),
    backupServices: addingImported(
      services,
      movedLinks([
        for (final service in preview.backupServices)
          if (!_isHeldList(service, liveServices)) service,
      ], kept),
    ),
    accountIds: kept,
  );
}

/// The passkeys of [preview] that [current] doesn't hold, by relying party
/// and credential id (or by id), each once. One the vault has in the Trash comes
/// under that one's id, so [addingImported] brings it back.
List<Passkey> newPasskeys(ImportPreview preview, List<Passkey> current) {
  String key(Passkey passkey) => jsonEncode(passkeyTagInput(passkey).values);
  final heldIds = _heldIds(current, preview.passkeys);
  final held = {for (final passkey in liveItems(current)) key(passkey)};
  final trashed = {
    for (final passkey in current)
      if (passkey.isTrashed) key(passkey): passkey,
  };
  return [
    for (final passkey in preview.passkeys)
      if (!heldIds.contains(passkey.id) && held.add(key(passkey)))
        switch (passkey.isTrashed ? null : trashed[key(passkey)]) {
          // The counter a site has seen never goes back
          final back? => passkey.copyWith(id: back.id, signCount: max(passkey.signCount, back.signCount)),
          null => passkey,
        },
  ];
}

/// The keys of [preview] that [current] doesn't hold, by [keyIdentity]: a
/// PGP key by its fingerprint, any other by its key pair. A key whose id is
/// already held by a live key (or an earlier imported key) gets a fresh id
/// from [newId] (a UUID by default), so two keys never share an id. A key the
/// vault has in the Trash comes under that one's id, so [addingImported] brings it
/// back: the vault's own copy when the two differ, so that no half of it is lost.
List<VaultKey> newKeys(ImportPreview preview, List<VaultKey> current, {String Function()? newId}) {
  final held = {for (final key in liveItems(current)) keyIdentity(key)};
  final heldIds = _heldIds(current, preview.keys);
  final trashed = {
    for (final key in current)
      if (key.isTrashed) keyIdentity(key): key,
  };
  final out = <VaultKey>[];
  for (final key in preview.keys) {
    if (!held.add(keyIdentity(key))) continue;
    final back = key.isTrashed ? null : trashed[keyIdentity(key)];
    final added = back != null
        ? (back.privateKey == key.privateKey ? key.copyWith(id: back.id) : back.withTrashedAt(null))
        : (heldIds.contains(key.id) ? key.copyWith(id: (newId ?? newUuid)()) : key);
    heldIds.add(added.id);
    out.add(added);
  }
  return out;
}

/// The PGP keys of [preview] that are keys [current] holds, by [keyIdentity],
/// with other halves: an import combines each with the held copy, as it
/// may hold user IDs, subkeys or signatures the vault's copy lacks
/// (openspec: add-pgp-key-editing, design decision 9).
List<VaultKey> keysToCombine(ImportPreview preview, List<VaultKey> current) {
  final held = {for (final key in liveItems(current)) keyIdentity(key): key};
  return [
    for (final key in preview.keys)
      if (key.kind == KeyKind.pgp && (held[keyIdentity(key)]?.privateKey ?? key.privateKey) != key.privateKey) key,
  ];
}

/// The on-key accounts of [preview] that [current] doesn't hold, by key and
/// name, each once (openspec: add-security-key-codes, decision 10). An
/// account whose id is already held by a live account (or an earlier imported
/// one) gets a fresh id from [newId] (a UUID by default), so two accounts
/// never share an id.
List<KeyAccount> newKeyAccounts(ImportPreview preview, List<KeyAccount> current, {String Function()? newId}) {
  final held = {for (final account in liveItems(current)) (account.device, account.name)};
  final heldIds = _heldIds(current, preview.keyAccounts);
  final out = <KeyAccount>[];
  for (final account in preview.keyAccounts) {
    if (!held.add((account.device, account.name))) continue;
    final added = heldIds.contains(account.id) ? account.copyWith(id: (newId ?? newUuid)()) : account;
    heldIds.add(added.id);
    out.add(added);
  }
  return out;
}

/// The notes of [preview] that [current] doesn't hold, by id. An attachment no longer names the server file of the export's
/// vault (`kemlockFile`): that file is under another item, so the new note's file is sent again from the phone.
List<SecureNote> newNotes(ImportPreview preview, List<SecureNote> current) {
  final held = _heldIds(current, preview.notes);
  return [
    for (final note in preview.notes)
      if (held.add(note.id)) _withoutServerFiles(note),
  ];
}

SecureNote _withoutServerFiles(SecureNote note) {
  final files = note.attachments;
  if (files == null || files.every((file) => kmUnnamedFile(file) == file)) {
    return note;
  }
  return note.copyWith(attachments: [for (final file in files) kmUnnamedFile(file)]);
}

/// What an import matches [login] by: the cleaner's credential keys, and for a login with no website its name too, as every
/// such login has the one empty site and two of them ("Router", "Printer") can share a user name and password.
Set<String> _importCredKeys(Login login, SiteResolver sites) {
  final keys = loginCredKeys(login, sites);
  if (login.rules.isNotEmpty) return keys;
  final name = normaliseUsername(login.name);
  return {
    for (final key in keys) jsonEncode([key, name]),
  };
}

/// The logins of [preview] that [current] doesn't hold, each once: those whose
/// id isn't held and whose site, username and password the vault doesn't hold
/// either (sites as [sites] reads them, the Public Suffix List's registrable
/// domains by default). One that matches in site and username alone is added,
/// for the duplicate cleaner to show.
/// When merging, a login linked to an imported account that the vault holds
/// already, so that the import skips it, is linked to the vault's copy
/// instead, so its code still goes with it ([accounts] is the vault's before
/// the import). Replacing takes the imported accounts as they are.
List<Login> newLogins(
  ImportPreview preview,
  List<Login> current, {
  required List<OtpAccount> accounts,
  required ImportMode mode,
  SiteResolver? sites,
}) {
  final resolver = sites ?? siteResolver();
  final held = _heldIds(current, preview.logins);
  final heldCredentials = {for (final login in liveItems(current)) ..._importCredKeys(login, resolver)};
  final imported = {for (final account in preview.accounts) account.id: account};
  final vaultIds = {for (final account in accounts) account.id};
  String? linked(String? id) {
    final account = imported[id];
    if (mode == ImportMode.replace || id == null || account == null || vaultIds.contains(id)) return id;
    return accounts.firstWhereOrNull((existing) => isSameAccount(existing, account))?.id ?? id;
  }

  return [
    for (final login in preview.logins)
      if (held.add(login.id) && !_importCredKeys(login, resolver).any(heldCredentials.contains))
        linked(login.accountId) == login.accountId ? login : login.copyWith(accountId: linked(login.accountId)),
  ];
}

/// The cards of [preview] that [current] doesn't hold, by id, each once. An
/// import only ever adds them.
List<PaymentCard> newCards(ImportPreview preview, List<PaymentCard> current) {
  final held = _heldIds(current, preview.cards);
  return [
    for (final card in preview.cards)
      if (held.add(card.id)) card,
  ];
}

/// The identities of [preview] that [current] doesn't hold, by id, each once.
List<Identity> newIdentities(ImportPreview preview, List<Identity> current) {
  final held = _heldIds(current, preview.identities);
  return [
    for (final identity in preview.identities)
      if (held.add(identity.id)) identity,
  ];
}

/// The File items of [preview] that [current] doesn't hold, by id, each once. The file no longer names the server file of the
/// export's vault (`kemlockFile`), which is under another item: it is sent again from the phone.
List<VaultFile> newFiles(ImportPreview preview, List<VaultFile> current) {
  final held = _heldIds(current, preview.files);
  return [
    for (final file in preview.files)
      if (held.add(file.id)) file.copyWith(file: kmUnnamedFile(file.file)),
  ];
}

/// The contacts of [preview] whose key [current] doesn't hold, by
/// fingerprint, each key once. A contact the vault already has is left as
/// it is, check and all; one whose key can't be read is left out. A contact with no key has no fingerprint to
/// hold it by: it is new when no contact of the vault has its id. Whatever its key, a contact is never added under an id the
/// vault holds (or an earlier contact of the import has taken): two contacts would share it.
List<Contact> newContacts(ImportPreview preview, List<Contact> current) {
  String? fingerprint(Contact contact) => contactKeyInfo(contact)?.primary.fingerprintHex;
  final held = {for (final contact in liveItems(current)) ?fingerprint(contact)};
  final ids = _heldIds(current, preview.contacts);
  bool isNew(Contact contact) {
    if (ids.contains(contact.id)) return false;
    if (contact.hasKey) {
      final print = fingerprint(contact);
      if (print == null || !held.add(print)) return false;
    }
    return ids.add(contact.id);
  }

  return [
    for (final contact in preview.contacts)
      if (isNew(contact)) contact,
  ];
}

/// What to do with an imported entry the vault holds already.
enum DuplicateChoice {
  /// Leave the vault's entry as it is and don't add the import's.
  skip,

  /// Add the import's entry beside the vault's.
  keepBoth,

  /// Put the import's entry in place of the vault's, which keeps its id.
  replace,
}

/// An import of one kind matched against the vault by [matchImport].
class MatchPlan<T> {
  const MatchPlan({required this.adds, required this.replaces, required this.matches});

  /// What is added: entries the vault doesn't hold, and those kept beside a match.
  final List<T> adds;

  /// The vault's entries to put an import's in place of, in order.
  final List<({T held, T incoming})> replaces;

  /// Every match, whatever was chosen for it, for the preview to show.
  final List<({T held, T incoming})> matches;
}

/// Matches [incoming] against [held] by the keys of the shared duplicate
/// rules (`keys` gives the texts that stand for an entry: equal in one of
/// them, or the same id, is a match), and sorts each match by what [choose]
/// says (skip when it is null). An entry of the import whose id repeats an
/// earlier one is taken once. An entry kept beside a match whose id is the
/// vault's gets a new one from [newId] through [withId].
///
/// A match that is in the Trash ([trashed]) is replaced by the import's entry, which brings it back, whatever [choose] says, unless
/// the import's own entry is in the Trash too: the import holds nothing newer than the deletion.
///
/// No rule of its own is here: the keys come from `duplicate_rules.dart`, so
/// import and the duplicate cleaner can't disagree.
MatchPlan<T> matchImport<T>({
  required Iterable<T> incoming,
  required Iterable<T> held,
  required Iterable<String> Function(T entry) keys,
  required String Function(T entry) idOf,
  required T Function(T entry, String id) withId,
  String Function()? newId,
  DuplicateChoice Function(T entry)? choose,
  bool Function(T entry)? trashed,
}) {
  String idKey(T entry) => '\u0000id\u0000${idOf(entry)}';
  final index = <String, T>{};
  for (final entry in held) {
    index.putIfAbsent(idKey(entry), () => entry);
    for (final key in keys(entry)) {
      index.putIfAbsent(key, () => entry);
    }
  }
  final taken = <String>{};
  final adds = <T>[];
  final replaces = <({T held, T incoming})>[];
  final matches = <({T held, T incoming})>[];
  for (final entry in incoming) {
    if (!taken.add(idOf(entry))) {
      continue;
    }
    T? match = index[idKey(entry)];
    if (match == null) {
      for (final key in keys(entry)) {
        match = index[key];
        if (match != null) {
          break;
        }
      }
    }
    if (match == null) {
      adds.add(entry);
      continue;
    }
    matches.add((held: match, incoming: entry));
    final restores = trashed != null && trashed(match) && !trashed(entry);
    switch (restores ? DuplicateChoice.replace : choose?.call(entry) ?? DuplicateChoice.skip) {
      case DuplicateChoice.skip:
        break;
      case DuplicateChoice.keepBoth:
        adds.add(index.containsKey(idKey(entry)) ? withId(entry, (newId ?? newUuid)()) : entry);
      case DuplicateChoice.replace:
        replaces.add((held: match, incoming: entry));
    }
  }
  return MatchPlan(adds: adds, replaces: replaces, matches: matches);
}

/// The logins of [preview] against [current]: a match is the same id, or the
/// same site, username and password. One that shares only the site and
/// username is added, and the cleaner shows the pair.
MatchPlan<Login> planLogins(
  ImportPreview preview,
  List<Login> current, {
  SiteResolver? sites,
  DuplicateChoice Function(Login entry)? choose,
  String Function()? newId,
}) {
  final resolver = sites ?? siteResolver();
  return matchImport(
    incoming: preview.logins,
    held: current,
    keys: (login) => _importCredKeys(login, resolver),
    idOf: (login) => login.id,
    withId: (login, id) => login.copyWith(id: id),
    newId: newId,
    choose: choose,
    trashed: (login) => login.isTrashed,
  );
}

/// The codes of [preview] against [current], matched by secret.
MatchPlan<OtpAccount> planCodes(
  ImportPreview preview,
  List<OtpAccount> current, {
  DuplicateChoice Function(OtpAccount entry)? choose,
  String Function()? newId,
}) => matchImport(
  incoming: preview.accounts,
  held: current,
  keys: (account) => [?codeSecret(account)],
  idOf: (account) => account.id,
  withId: (account, id) => account.copyWith(id: id),
  newId: newId,
  choose: choose,
  trashed: (account) => account.isTrashed,
);

/// The passkeys of [preview] against [current], matched by relying party and credential id.
MatchPlan<Passkey> planPasskeys(
  ImportPreview preview,
  List<Passkey> current, {
  DuplicateChoice Function(Passkey entry)? choose,
  String Function()? newId,
}) => matchImport(
  incoming: preview.passkeys,
  held: current,
  keys: (passkey) => [jsonEncode(passkeyTagInput(passkey).values)],
  idOf: (passkey) => passkey.id,
  withId: (passkey, id) => passkey.copyWith(id: id),
  newId: newId,
  choose: choose,
  trashed: (passkey) => passkey.isTrashed,
);

/// The cards of [preview] against [current], matched by number and expiry.
MatchPlan<PaymentCard> planCards(
  ImportPreview preview,
  List<PaymentCard> current, {
  DuplicateChoice Function(PaymentCard entry)? choose,
  String Function()? newId,
}) => matchImport(
  incoming: preview.cards,
  held: current,
  keys: (card) => [if (cardTagInput(card) case final input?) jsonEncode(input.values)],
  idOf: (card) => card.id,
  withId: (card, id) => card.copyWith(id: id),
  newId: newId,
  choose: choose,
  trashed: (card) => card.isTrashed,
);

/// [held] with [incoming] in its place at [at] (epoch ms): [held]'s id,
/// space, time added and link to its code, and the password history it had.
/// A password the import brings that differs from [held]'s becomes the
/// login's, and the one it replaces goes first into the previous passwords,
/// as sync's merge keeps them. Its earlier versions (`history`) stay too, with what [held] held among them: an import is a change
/// of the item like any other, and an imported file carries no history of its own to put in their place.
Login replacingLogin(Login held, Login incoming, int at) {
  final merged = incoming.copyWith(
    id: held.id,
    addedAt: held.addedAt,
    spaceId: held.spaceId ?? unset,
    accountId: held.accountId ?? unset,
    password: held.password ?? unset,
    passwordChangedAt: held.passwordChangedAt ?? unset,
    previousPasswords: held.previousPasswords ?? unset,
    updatedAt: at,
  );
  final next = incoming.password;
  final replaced = next == null || next.isEmpty ? merged : merged.withPassword(next, at);
  return keepingChange(withVersions(replaced, versionsOf(held)), held, at: at);
}

/// [held] with [incoming] in its place at [at]: [held]'s id, space, order and
/// time added, and the higher counter of the two for a counter-based code.
OtpAccount replacingCode(OtpAccount held, OtpAccount incoming, int at) => incoming.copyWith(
  id: held.id,
  addedAt: held.addedAt,
  spaceId: held.spaceId ?? unset,
  order: held.order ?? unset,
  counter: raisedCounter(held, incoming) ?? held.counter ?? unset,
  updatedAt: at,
);

/// [held] with [incoming] in its place at [at]: [held]'s id and time added, keeping the higher signature counter of the two.
Passkey replacingPasskey(Passkey held, Passkey incoming, int at) => incoming.copyWith(
  id: held.id,
  addedAt: held.addedAt,
  signCount: held.signCount > incoming.signCount ? held.signCount : incoming.signCount,
  updatedAt: at,
);

/// [held] with [incoming] in its place at [at]: [held]'s id, space and time added, and its earlier versions with what it held among
/// them (see [replacingLogin]).
PaymentCard replacingCard(PaymentCard held, PaymentCard incoming, int at) => keepingChange(
  withVersions(incoming.copyWith(id: held.id, addedAt: held.addedAt, spaceId: held.spaceId ?? unset, updatedAt: at), versionsOf(held)),
  held,
  at: at,
);
