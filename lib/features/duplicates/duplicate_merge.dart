// What a merge keeps (the add-duplicate-cleaner plan, design 6): the fields
// that differ in a group, the value each is taken from, the item that stays,
// and the item that results. Where two copies hold different values the field
// is offered as a choice; what the kept item lacks is taken from the others,
// and lists (tags, attachments, documents, backup codes) are joined. A shared
// item takes neither from the person's own vault nor from another space,
// since every member would read it: `MergeChoices.leftOut` says what stays
// behind on the copies that go. `VaultController.mergeDuplicates` saves the
// result, and the merge sheet shows the choices, so both read the same rules:
//
// - each field preselects the newest value, and any other can be picked;
// - a login keeps the union of its group's websites, with the narrower rule
//   where one address has two, and the tags;
// - no password is lost: the ones not kept go among the kept login's
//   previous passwords, the newest first, five at most;
// - a held HOTP code keeps the highest counter;
// - when the group is across places, the space's copy stays, and when the
//   person can't change it only the other copy goes.
//
// Pure Dart, no Flutter package.
library;

import '../../core/websites.dart' show normaliseWebsite;
import '../../crypto/account/encoding.dart' show Owner;
import '../../models/backup_service.dart';
import '../../models/contact.dart';
import '../../models/identity.dart';
import '../../models/item_link.dart';
import '../../models/json.dart';
import '../../models/login.dart';
import '../../models/otp_account.dart';
import '../../models/passkey.dart';
import '../../models/payment_card.dart';
import '../../models/secure_note.dart';
import '../../models/vault_entry.dart';
import '../../models/vault_file.dart';
import '../../models/vault_key.dart';
import '../../models/website_rule.dart';
import '../../vault/item_links.dart';
import '../contacts/contact_key_info.dart';
import '../keys/key_bridge.dart' show combinedPgpKey;
import '../sync/kemlock/km_files.dart' show kmUnnamedFile;
import '../sync/sync_merge.dart' show Lists;
import 'dedup_cache.dart';
import 'dedup_tagger.dart';
import 'duplicate_normalise.dart' show normaliseDocumentNumber;

/// One field of an item that a merge can take from either copy. Its [id] names the label
/// (`duplicates.field.<id>`), and [read] gives its text, null when the item has none.
final class MergeField {
  const MergeField(this.id, this.read);

  final String id;
  final String? Function(Object item) read;
}

/// The fields of [item]'s kind a person can pick between.
List<MergeField> mergeFieldsOf(Object item) => switch (item) {
  Login() => [
    MergeField('name', (item) => (item as Login).name),
    MergeField('username', (item) => (item as Login).username),
    MergeField('password', (item) => (item as Login).password),
    MergeField('note', (item) => (item as Login).note),
  ],
  OtpAccount() => [
    MergeField('issuer', (item) => (item as OtpAccount).issuer),
    MergeField('label', (item) => (item as OtpAccount).label),
    MergeField('note', (item) => (item as OtpAccount).note),
  ],
  SecureNote() => [
    MergeField('title', (item) => (item as SecureNote).title),
    MergeField('text', (item) => (item as SecureNote).text),
    MergeField('managementKey', (item) => (item as SecureNote).piv?.managementKey),
  ],
  BackupService() => [
    MergeField('name', (item) => (item as BackupService).serviceName),
    MergeField('note', (item) => (item as BackupService).note),
  ],
  Passkey() => [
    MergeField('service', (item) => (item as Passkey).rpName),
    MergeField('username', (item) => (item as Passkey).userName),
    MergeField('displayName', (item) => (item as Passkey).userDisplayName),
    MergeField('label', (item) => (item as Passkey).label),
    MergeField('note', (item) => (item as Passkey).note),
  ],
  PaymentCard() => [
    MergeField('name', (item) => (item as PaymentCard).name),
    MergeField('cardholder', (item) => (item as PaymentCard).cardholder),
    MergeField('brand', (item) => (item as PaymentCard).brand),
    MergeField('code', (item) => (item as PaymentCard).code),
    MergeField('pin', (item) => (item as PaymentCard).pin),
    MergeField('expiry', (item) => _monthText((item as PaymentCard).expMonth, item.expYear)),
    MergeField('validFrom', (item) => _monthText((item as PaymentCard).validFromMonth, item.validFromYear)),
    MergeField('note', (item) => (item as PaymentCard).note),
  ],
  Identity() => [
    MergeField('name', (item) => (item as Identity).name),
    MergeField('honorific', (item) => (item as Identity).title),
    MergeField('givenName', (item) => (item as Identity).givenName),
    MergeField('middleName', (item) => (item as Identity).middleName),
    MergeField('familyName', (item) => (item as Identity).familyName),
    MergeField('company', (item) => (item as Identity).company),
    MergeField('email', (item) => (item as Identity).email),
    MergeField('phone', (item) => (item as Identity).phone),
    MergeField('username', (item) => (item as Identity).username),
    MergeField('birthDate', (item) => (item as Identity).birthDate),
    MergeField('address', (item) => _addressText((item as Identity).address)),
    MergeField('note', (item) => (item as Identity).note),
  ],
  VaultFile() => [MergeField('name', (item) => (item as VaultFile).name), MergeField('note', (item) => (item as VaultFile).notes)],
  VaultKey() => [MergeField('name', (item) => (item as VaultKey).name), MergeField('note', (item) => (item as VaultKey).note)],
  Contact() => [
    MergeField('name', (item) => (item as Contact).name),
    MergeField('company', (item) => (item as Contact).company),
    MergeField('email', (item) => (item as Contact).email),
    MergeField('phone', (item) => (item as Contact).phone),
    MergeField('address', (item) => (item as Contact).address),
    MergeField('note', (item) => (item as Contact).note),
    MergeField('publicKey', (item) => contactKeyInfo(item as Contact)?.primary.fingerprintHex),
  ],
  _ => const [],
};

String? _monthText(int? month, int? year) =>
    month == null && year == null ? null : '${month == null ? '' : '$month'.padLeft(2, '0')}/${year ?? ''}';

String? _addressText(IdentityAddress? address) {
  if (address == null) return null;
  return [
    ...?address.lines,
    address.city,
    address.region,
    address.postalCode,
    address.country,
  ].whereType<String>().where((part) => part.isNotEmpty).join(', ');
}

/// What a merge leaves only on the copies that go (see [MergeChoices.leftOut]).
enum MergeLeftOutKind {
  /// Members the item that stays doesn't take: a phone number, a brand, or for a view-only item any value of its own.
  details,
  tags,
  websites,
  attachments,
  documents,

  /// Passwords the item that stays neither has nor keeps as a previous one.
  passwords,
  backupCodes,
  passkeys,
  customFields,

  /// Copies of a key whose private half, or a part of it, the item that stays doesn't take.
  keys,

  /// Codes that end up tied to no login.
  codes,
}

/// What a merge leaves behind, for the screen to say before the person merges.
final class MergeLeftOut {
  const MergeLeftOut({this.counts = const {}, this.untiedCodes = const {}});

  /// How many of each kind; only the kinds with at least one.
  final Map<MergeLeftOutKind, int> counts;

  /// The ids of the codes [MergeLeftOutKind.codes] counts.
  final Set<String> untiedCodes;

  bool get isEmpty => counts.isEmpty;
}

/// The choices of one merge: the group's [items], the one that stays, and the item each differing
/// field is taken from. A new value is made by [withKept] and [withPick].
final class MergeChoices {
  MergeChoices._(this.items, this.keptId, this._picks, this.readOnlySlots, this.hiddenPasswords);

  /// The choices a merge of [items], one group, starts with. [readOnlySlots] are the places whose
  /// items the person can't change (a space they only read); none today for a WebDAV space.
  ///
  /// The item that stays is the space's copy when the group is across places, the newest one
  /// otherwise.
  factory MergeChoices(List<DedupItem> items, {Set<String> readOnlySlots = const {}, Set<String> hiddenPasswords = const {}}) {
    if (items.length < 2) {
      throw ArgumentError.value(items.length, 'items', 'a merge takes two items or more');
    }
    return MergeChoices._(items, _defaultKept(items).id, const {}, readOnlySlots, hiddenPasswords);
  }

  final List<DedupItem> items;

  /// The id of the item that stays.
  final String keptId;
  final Map<String, String> _picks;

  /// The slots of the places whose items can't be changed.
  final Set<String> readOnlySlots;

  /// The ids of the logins whose password a space hides from this account. A group holding one never merges
  /// passwords: the password isn't a choice, and a hidden one never becomes a previous password of another login,
  /// where it would show.
  final Set<String> hiddenPasswords;

  bool get _passwordsHidden => items.any((item) => hiddenPasswords.contains(item.id));

  DedupItem get kept => items.firstWhere((item) => item.id == keptId);

  /// The items that go, in the order the group lists them.
  List<DedupItem> get removed => [
    for (final item in items)
      if (item.id != keptId) item,
  ];

  /// Whether the items are in more than one place.
  bool get acrossPlaces => items.map((item) => item.slot).toSet().length > 1;

  /// Whether the item that stays can't be changed, so a merge only removes the others.
  bool get keptIsReadOnly => readOnlySlots.contains(kept.slot);

  /// Whether the item that stays takes what [item] has and the merge sheet doesn't show: an item of the person's own vault takes
  /// from every copy, a shared one only from copies of its own space, which its members read already.
  bool _joins(DedupItem item) => kept.slot == vaultSlot || item.slot == kept.slot;

  /// What only the copies that go hold, and the item that stays won't: what a shared item doesn't take from another place, what
  /// a view-only one can't take, and the codes that lose their login. [codes] are the vault's, and [account] is the Klavidor
  /// Server account's user owner, which a link may name a legacy entry by. A field that differs and is offered as a choice is
  /// not counted.
  MergeLeftOut leftOut({required Iterable<OtpAccount> codes, Owner? account}) {
    final result = merged(0);
    final held = mergeJsonOf(result);
    final gone = [for (final item in removed) mergeJsonOf(item.item)];
    final counts = <MergeLeftOutKind, int>{};
    void count(MergeLeftOutKind kind, int number) {
      if (number > 0) counts[kind] = number;
    }

    final shown = {for (final field in differing) ..._membersOf(kept.item, field.id)};
    count(
      MergeLeftOutKind.details,
      {
        for (final source in gone)
          for (final MapEntry(:key, :value) in source.entries)
            if (!_uncounted.contains(key) &&
                !shown.contains(key) &&
                !_isBlank(value) &&
                (_isBlank(held[key]) || (keptIsReadOnly && !jsonEquals(held[key], value))))
              key,
      }.length,
    );

    int missing(String member, bool Function(Object? held, Object? other) same) {
      List<Object?> list(Map<String, Object?> json) => switch (json[member]) {
        final List<Object?> list => list,
        _ => const [],
      };
      final there = list(held);
      final lost = <Object?>[];
      for (final source in gone) {
        for (final entry in list(source)) {
          if (!there.any((other) => same(other, entry)) && !lost.any((other) => same(other, entry))) lost.add(entry);
        }
      }
      return lost.length;
    }

    count(MergeLeftOutKind.tags, missing('tags', (held, other) => held == other));
    count(MergeLeftOutKind.attachments, missing('attachments', _sameAttachment) + missing('unreadAttachments', jsonEquals));
    count(MergeLeftOutKind.documents, missing('documents', _sameDocument));
    count(MergeLeftOutKind.backupCodes, missing('codes', _sameBackupCode));
    count(MergeLeftOutKind.passkeys, missing('passkeys', _samePasskeyEntry));
    final there = _rulesOf(result);
    final addresses = {for (final rule in there) rule.uri};
    final hosts = {
      for (final rule in there)
        if (rule.match == null) rule.host,
    };
    count(
      MergeLeftOutKind.websites,
      {
        for (final item in removed)
          for (final rule in _rulesOf(item.item))
            // A bare host says nothing a fuller address on that host doesn't
            if (!addresses.contains(rule.uri) && !(rule.isBareDefault && hosts.contains(rule.host))) rule.uri,
      }.length,
    );
    if (result is Login) {
      Set<String> passwords(Login login) =>
          {?login.password, for (final old in login.previousPasswords ?? const <PreviousPassword>[]) old.password}..remove('');
      count(
        MergeLeftOutKind.passwords,
        {
          for (final item in removed)
            if (!hiddenPasswords.contains(item.id)) ...passwords(item.item as Login),
        }.difference(passwords(result)).length,
      );
    }
    count(
      MergeLeftOutKind.customFields,
      customFieldsLeftBehind(kept.item as VaultEntry<Object?>, [
        for (final item in removed) item.item as VaultEntry<Object?>,
      ], keptWritable: !keptIsReadOnly),
    );
    if (result is VaultKey) {
      count(
        MergeLeftOutKind.keys,
        removed.where((item) {
          final other = item.item as VaultKey;
          return !other.isOnCard && other.privateKey != result.privateKey && (keptIsReadOnly || !_joins(item));
        }).length,
      );
    }
    final untied = result is Login ? _untiedCodes(result, codes, account) : <String>{};
    count(MergeLeftOutKind.codes, untied.length);
    return MergeLeftOut(counts: counts, untiedCodes: untied);
  }

  /// The codes a login that goes was tied to by its `accountId` alone, when [result] is tied to another or takes none.
  Set<String> _untiedCodes(Login result, Iterable<OtpAccount> codes, Owner? account) {
    Set<String> namesOf(VaultEntry<Object?> entry) => {entry.id.toLowerCase(), linkIdOf(entry, account: account).toLowerCase()};
    final logins = [for (final item in items) item.item as Login];
    final loginNames = {for (final login in logins) ...namesOf(login)};
    // Links of the copies that go are carried to the one that stays, unless it can't be changed
    final linking = keptIsReadOnly ? [kept.item as Login] : logins;
    final untied = <String>{};
    for (final item in removed) {
      final id = (item.item as Login).accountId;
      if (id == null || id == result.accountId) continue;
      final code = codes.where((code) => code.id == id).firstOrNull;
      if (code == null) continue;
      final names = namesOf(code);
      final tied =
          loginNames.contains(code.linkedLoginId?.toLowerCase()) ||
          code.links.readable.any((link) => loginNames.contains(link.key)) ||
          linking.any((login) => login.links.readable.any((link) => names.contains(link.key)));
      if (!tied) untied.add(id);
    }
    return untied;
  }

  /// The fields whose text differs between the items. None when the kept item can't be changed.
  List<MergeField> get differing {
    if (keptIsReadOnly) {
      return const [];
    }
    return [
      for (final field in mergeFieldsOf(kept.item))
        if (!(field.id == 'password' && kept.item is Login && _passwordsHidden) &&
            items.map((item) => field.read(item.item) ?? '').toSet().length > 1)
          field,
    ];
  }

  /// The item [field] is taken from: the one picked, else the newest that has a value (the newest
  /// at all when none has).
  DedupItem pickFor(MergeField field) {
    final picked = _picks[field.id];
    if (picked != null) {
      final item = items.where((item) => item.id == picked);
      if (item.isNotEmpty) {
        return item.first;
      }
    }
    final withValue = items.where((item) => (field.read(item.item) ?? '').isNotEmpty).toList();
    return _newest(withValue.isEmpty ? items : withValue);
  }

  /// These choices with [field] taken from [itemId].
  MergeChoices withPick(MergeField field, String itemId) =>
      MergeChoices._(items, keptId, {..._picks, field.id: itemId}, readOnlySlots, hiddenPasswords);

  /// These choices with [itemId] staying, and every pick left to the newest again.
  MergeChoices withKept(String itemId) => MergeChoices._(items, itemId, const {}, readOnlySlots, hiddenPasswords);

  /// What the merge does to the links and custom fields of the vault [lists] hold (`relinkForMerge`): the item that results with the
  /// links and fields of the items that go joined to its own, and the other entries that named one of them now naming it. [account]
  /// is the Klavidor Server account's user owner. The kept item is [merged] (`MergeRelink.kept`), so save that one, the entries in
  /// `MergeRelink.others`, and delete the [removed]; a merge record keeps `MergeRelink.undo` ([MergeRecord.relinkUndo]).
  MergeRelink relink(Lists lists, {required int now, Owner? account}) => relinkForMerge(
    lists,
    kept: merged(now) as VaultEntry<Object?>,
    removed: [for (final item in removed) item.item as VaultEntry<Object?>],
    now: now,
    account: account,
    keptWritable: !keptIsReadOnly,
  );

  /// The item that results, made at [now] (epoch ms): the kept item with the picked fields and what
  /// the others add. It isn't stamped; the controller does that on saving. Its links and custom fields are as the kept item held
  /// them: [relink] joins the others'. A PGP key whose copies hold different packets is joined by [keepingKeyHalves].
  Object merged(int now) {
    final keptItem = kept.item;
    if (keptIsReadOnly) {
      return keptItem;
    }
    final picked = {for (final field in differing) field.id: pickFor(field).item};
    final text = {for (final field in differing) field.id: field.read(picked[field.id]!)};
    final byAge = [...removed]..sort((a, b) => b.changedAt.compareTo(a.changedAt));
    final others = [
      for (final item in byAge)
        if (_joins(item)) item.item,
    ];
    final elsewhere = [
      for (final item in byAge)
        if (!_joins(item)) item.item,
    ];
    final joined = [keptItem, ...others];
    final base = switch (keptItem) {
      final Login login => _mergedLogin(
        login,
        text,
        [for (final item in items) item.item as Login],
        joined.cast<Login>(),
        now,
        hiddenPasswords,
      ),
      final OtpAccount code => _mergedCode(
        code,
        issuer: text['issuer'] ?? code.issuer,
        label: text['label'] ?? code.label,
        all: [for (final item in items) item.item as OtpAccount],
        joined: joined.cast<OtpAccount>(),
      ),
      final BackupService service => _mergedServiceSites(service, others.whereType<BackupService>().toList()),
      _ => keptItem,
    };
    // Of a picked contact key from another place only the key and where it came from: who checked it and at which address
    // is the person's own
    final foreignKey = picked['publicKey'] != null && elsewhere.contains(picked['publicKey']);
    return _keepingAll(base, picked, others, elsewhere: elsewhere, foreignKey: foreignKey);
  }
}

/// [kept], a key, with what the [removed] copies of the same PGP key hold that it lacks (`combinedPgpKey`): a subkey or a
/// secret a merge would otherwise remove with them, from copies of its own space alone when it is shared. Keys of other
/// kinds come back as they are. Every host of the cleaner applies it to the key [MergeChoices.merged] or
/// [MergeChoices.relink] made, before it saves it.
Future<VaultKey> keepingKeyHalves(VaultKey kept, Iterable<VaultKey> removed) async {
  var out = kept;
  for (final other in removed) {
    // A shared key takes nothing from the person's own vault or another space
    if ((kept.spaceId ?? '').isNotEmpty && other.spaceId != kept.spaceId) continue;
    out = await combinedPgpKey(out, other) ?? out;
  }
  return out;
}

/// Members a merge never takes from a copy that goes: what says which item this is and where it lives, what [relinkForMerge]
/// and the passwords' and websites' own rules join, and what defines a code or a key's private half.
const _neverFilled = {
  'id',
  'spaceId',
  'trashedAt',
  'updatedAt',
  'addedAt',
  'links',
  'fields',
  'history',
  'healthIgnore',
  'password',
  'passwordChangedAt',
  'previousPasswords',
  'websites',
  'uris',
  'urls',
  'type',
  'counter',
  'secret',
  'algorithm',
  'digits',
  'period',
  'card',
  'private',
  'protected',
  'attachments',
};

/// A contact's key and what was found out about it, which only go together.
const _contactKeyMembers = ['public', 'source', 'sourceEmail', 'checkedAt', 'checkedFingerprint', 'checkedAddresses'];

/// Members [MergeChoices.leftOut] doesn't count among the details: those counted as a kind of their own, and bookkeeping.
const _uncounted = {
  ..._neverFilled,
  'accountId',
  'pinned',
  'favorite',
  'tags',
  'documents',
  'codes',
  'passkeys',
  'unreadAttachments',
  'breachesDismissed',
  'order',
  'source',
  'importedFrom',
  'sourceEmail',
  'checkedAt',
  'checkedFingerprint',
  'checkedAddresses',
  'signCount',
  'file',
};

/// The addresses a web body holds in `urls`, which a login's `websites` reduces to hosts.
List<String> _urlsIn(Login login) => [
  if (login.extra['urls'] case final List<Object?> urls)
    for (final url in urls)
      if (url is String && url.trim().isNotEmpty) url,
];

/// The rules of [login], with the full addresses of a body that keeps them in `urls` alone (a web login with no `uris`).
List<WebsiteRule> _addressRules(Login login) {
  final urls = _urlsIn(login);
  if (login.uris != null || urls.isEmpty) return login.rules;
  return reconcileRules([for (final url in urls) WebsiteRule(url)], login.websites ?? const []);
}

/// [out], a merged login of copies with no rules of their own, with the `urls` of every one of the [copies] joined: its
/// `websites` hold their hosts alone, and the full addresses are only there. A host no address names is listed as it is, so
/// both members agree.
Login _joinedUrls(Login out, List<Login> copies) {
  final hosts = out.websites ?? const <String>[];
  final urls = {
    for (final login in copies)
      for (final url in _urlsIn(login))
        // An address of a host `websites` doesn't list is kept without being listed
        if (normaliseWebsite(url) case final host when host == null || !listsHost(host) || hosts.contains(host)) url,
  };
  if (urls.isEmpty) return out;
  final named = {for (final url in urls) ?normaliseWebsite(url)};
  return out.copyWith(
    extra: {
      ...out.extra,
      'urls': [
        ...urls,
        for (final host in hosts)
          if (!named.contains(host)) host,
      ],
    },
  );
}

List<WebsiteRule> _rulesOf(Object item) => switch (item) {
  final Login login => _addressRules(login),
  final OtpAccount code => code.rules,
  final BackupService service => service.rules,
  _ => const [],
};

/// The members of [item]'s body that the merge field [field] stands for.
List<String> _membersOf(Object item, String field) => switch (field) {
  'name' => item is BackupService ? const ['serviceName'] : const ['name'],
  'username' => item is Passkey ? const ['userName'] : const ['username'],
  'service' => const ['rpName'],
  'displayName' => const ['userDisplayName'],
  'note' => item is VaultFile ? const ['notes'] : const ['note'],
  'honorific' => const ['title'],
  'expiry' => const ['expMonth', 'expYear'],
  'validFrom' => const ['validFromMonth', 'validFromYear'],
  'managementKey' => const ['piv'],
  'publicKey' => _contactKeyMembers,
  _ => [field],
};

bool _isBlank(Object? value) =>
    value == null || (value is String && value.isEmpty) || (value is List && value.isEmpty) || (value is Map && value.isEmpty);

/// [result] with each [picked] field taken from the item picked, what it lacks filled from [others] (the newest first), and their
/// lists joined to its own. From the [elsewhere] copies, whose contents don't go into a shared item, it takes only what keeps a
/// sign-in working: the highest passkey counter, and that a backup code was used.
Object _keepingAll(
  Object result,
  Map<String, Object> picked,
  List<Object> others, {
  required List<Object> elsewhere,
  required bool foreignKey,
}) {
  final json = {...mergeJsonOf(result)};
  final sources = [for (final other in others) mergeJsonOf(other)];
  final chosen = <String>{};
  for (final MapEntry(key: field, value: item) in picked.entries) {
    // A login's password and what goes with it are `_mergedLogin`'s
    if (field == 'password') continue;
    final from = mergeJsonOf(item);
    final foreign = foreignKey && field == 'publicKey';
    for (final member in _membersOf(result, field)) {
      chosen.add(member);
      // The same key from another place leaves what the kept item knows of it
      if (foreign && from['public'] == json['public']) continue;
      if (from.containsKey(member) && !(foreign && member != 'public' && member != 'source')) {
        json[member] = from[member];
      } else {
        json.remove(member);
      }
    }
  }
  for (final source in sources) {
    for (final MapEntry(:key, :value) in source.entries) {
      if (chosen.contains(key) || _neverFilled.contains(key) || (result is Contact && _contactKeyMembers.contains(key))) continue;
      if (_isBlank(json[key]) && !_isBlank(value)) json[key] = value;
    }
  }
  for (final flag in const ['pinned', 'favorite']) {
    if (sources.any((source) => source[flag] == true)) json[flag] = true;
  }
  _join(json, sources, 'tags', (held, other) => held == other);
  _join(json, sources, 'attachments', _sameAttachment, taken: _asResent);
  _join(json, sources, 'documents', _sameDocument, fill: true);
  _join(json, sources, 'codes', _sameBackupCode, fill: true);
  _join(json, sources, 'passkeys', _samePasskeyEntry);
  if (result is Passkey) {
    var count = result.signCount;
    for (final other in [...others, ...elsewhere].whereType<Passkey>()) {
      if (other.signCount > count) count = other.signCount;
    }
    if (count > 0) json['signCount'] = count;
  }
  if (result is Contact) _keepContactKey(json, sources);
  // A copy on a card holds a stub: one that holds the key itself keeps it here
  if (result is VaultKey && result.isOnCard) {
    for (final source in sources) {
      if (source['card'] == null && !_isBlank(source['private'])) {
        json
          ..['private'] = source['private']
          ..['public'] = source['public'] ?? json['public']
          ..['protected'] = source['protected']
          ..remove('card');
        break;
      }
    }
  }
  _markUsed(json, [for (final other in elsewhere) mergeJsonOf(other)]);
  return mergeItemOf(mergeKindOf(result), json)!;
}

/// A backup code of [json] used in any of the [sources] is used: nothing new goes into the item, and a spent code isn't
/// offered again.
void _markUsed(Map<String, Object?> json, List<Map<String, Object?>> sources) {
  final codes = json['codes'];
  if (codes is! List<Object?> || sources.isEmpty) return;
  final used = [
    for (final source in sources)
      if (source['codes'] case final List<Object?> list)
        for (final entry in list)
          if (entry is Map<String, Object?> && entry['used'] == true) entry,
  ];
  json['codes'] = [
    for (final entry in codes)
      if (entry is Map<String, Object?> && entry['used'] != true)
        switch (used.where((other) => other['code'] == entry['code']).firstOrNull) {
          final other? => {...entry, 'used': true, 'usedAt': ?other['usedAt']},
          null => entry,
        }
      else
        entry,
  ];
}

/// Appends to the list [member] of [json] each entry of the [sources]' that [same] matches with none there. With [fill], an
/// entry that matches gives the one there the members it lacks, and a backup code used in one copy is used.
void _join(
  Map<String, Object?> json,
  List<Map<String, Object?>> sources,
  String member,
  bool Function(Object? held, Object? other) same, {
  bool fill = false,
  Object? Function(Object? entry)? taken,
}) {
  final added = [
    for (final source in sources)
      if (source[member] case final List<Object?> list) ...list,
  ];
  if (added.isEmpty) return;
  final out = <Object?>[if (json[member] case final List<Object?> list) ...list];
  for (final entry in added) {
    final at = out.indexWhere((held) => same(held, entry));
    if (at < 0) {
      out.add(taken == null ? entry : taken(entry));
    } else if (fill) {
      final held = out[at];
      if (held is Map<String, Object?> && entry is Map<String, Object?>) {
        out[at] = {
          ...held,
          for (final MapEntry(:key, :value) in entry.entries)
            if (_isBlank(held[key]) || (key == 'used' && value == true)) key: value,
        };
      }
    }
  }
  json[member] = out;
}

/// An attachment taken from a copy that goes, without the server file it named: that file is under the other item, and goes
/// with it, so the kept item's file is sent again from this device (as an import does).
Object? _asResent(Object? entry) => entry is Map<String, Object?> ? kmUnnamedFile(NoteAttachment.fromJson(entry)).toJson() : entry;

bool _sameAttachment(Object? held, Object? other) {
  if (held is! Map || other is! Map) return jsonEquals(held, other);
  return held['id'] == other['id'] || (held['sha256'] != null && held['sha256'] == other['sha256']);
}

bool _sameDocument(Object? held, Object? other) {
  if (held is! Map || other is! Map) return jsonEquals(held, other);
  // A number too short to tell documents apart is compared as written
  String number(Map<Object?, Object?> document) => normaliseDocumentNumber('${document['number']}') ?? '${document['number']}';
  return held['type'] == other['type'] && number(held) == number(other);
}

bool _sameBackupCode(Object? held, Object? other) => held is Map && other is Map ? held['code'] == other['code'] : jsonEquals(held, other);

bool _samePasskeyEntry(Object? held, Object? other) =>
    held is Map && other is Map ? held['credentialId'] == other['credentialId'] : jsonEquals(held, other);

/// A contact's key goes with what is known of it: one kept without a key takes the newest copy's, and one not checked takes the
/// check another copy made of the same key.
void _keepContactKey(Map<String, Object?> json, List<Map<String, Object?>> sources) {
  if (_isBlank(json['public'])) {
    for (final source in sources) {
      if (_isBlank(source['public'])) continue;
      for (final member in _contactKeyMembers) {
        if (source.containsKey(member)) {
          json[member] = source[member];
        } else {
          json.remove(member);
        }
      }
      break;
    }
  }
  if (json['checkedAt'] != null || _isBlank(json['public'])) return;
  final print = contactKeyInfo(Contact.fromJson(json))?.primary.fingerprintHex;
  if (print == null) return;
  for (final source in sources) {
    if (source['checkedAt'] == null || source['checkedFingerprint'] != print) continue;
    for (final member in const ['checkedAt', 'checkedFingerprint', 'checkedAddresses']) {
      if (source.containsKey(member)) json[member] = source[member];
    }
    break;
  }
}

/// [kept], a list of backup codes, with the websites of every copy, the narrower rule where one address has two.
BackupService _mergedServiceSites(BackupService kept, List<BackupService> others) {
  if (others.every((service) => service.rules.isEmpty)) return kept;
  final sites = websitesOf(mergeRules([kept.rules, for (final service in others) service.rules]));
  return kept.copyWith(websites: sites.websites ?? unset, uris: sites.uris ?? unset);
}

DedupItem _newest(List<DedupItem> items) {
  var newest = items.first;
  for (final item in items.skip(1)) {
    if (item.changedAt > newest.changedAt) {
      newest = item;
    }
  }
  return newest;
}

/// The item that stays by default: the space's copy when the group is across places (the newest
/// of them if several), else the newest; of keys, one that holds its private half over one on a card.
DedupItem _defaultKept(List<DedupItem> items) {
  var from = items;
  if (items.map((item) => item.slot).toSet().length > 1) {
    final inSpaces = items.where((item) => (item.spaceId ?? '').isNotEmpty).toList();
    if (inSpaces.isNotEmpty) {
      from = inSpaces;
    }
  }
  final held = from.where((item) => !(item.item is VaultKey && (item.item as VaultKey).isOnCard)).toList();
  return _newest(held.isEmpty ? from : held);
}

int? _highestCounter(Iterable<OtpAccount> codes) {
  final held = [
    for (final code in codes)
      if (code.kind == OtpType.hotp) code.counter ?? 0,
  ];
  return held.isEmpty ? null : held.reduce((a, b) => a > b ? a : b);
}

/// The code that results: the kept one with the picked name, the highest counter of a held HOTP code, and what the removed copies add,
/// as a login's merge keeps it: the tags, and the websites with the narrower rule where one address has two.
OtpAccount _mergedCode(
  OtpAccount kept, {
  required String issuer,
  required String label,
  required List<OtpAccount> all,
  required List<OtpAccount> joined,
}) {
  final others = [
    for (final code in joined)
      if (code.id != kept.id) code,
  ]..sort((a, b) => b.changedAt.compareTo(a.changedAt));
  final rules = mergeRules([kept.rules, for (final code in others) code.rules]);
  final sites = websitesOf(rules);
  final tags = <String>{...?kept.tags, for (final code in others) ...?code.tags}.toList();
  return kept.copyWith(
    issuer: issuer,
    label: label,
    counter: _highestCounter(all) ?? keep,
    tags: tags.isEmpty ? unset : tags,
    websites: sites.websites ?? unset,
    uris: sites.uris ?? unset,
  );
}

/// The kept login with the picked fields. Websites, tags, the pin and old passwords are joined from the [joined] copies; the
/// link to a code is taken from any of [all], as an id says nothing to another member.
Login _mergedLogin(Login kept, Map<String, String?> text, List<Login> all, List<Login> joined, int now, Set<String> hiddenPasswords) {
  final others = [
    for (final login in joined)
      if (login.id != kept.id) login,
  ]..sort((a, b) => b.changedAt.compareTo(a.changedAt));
  final every = [
    for (final login in all)
      if (login.id != kept.id) login,
  ]..sort((a, b) => b.changedAt.compareTo(a.changedAt));
  // The passwords the member can't read stay with their own login, and never move into another
  final readable = [
    for (final login in others)
      if (!hiddenPasswords.contains(login.id)) login,
  ];
  final password = text.containsKey('password') ? text['password'] : kept.password;
  final pickedPassword = all.firstWhere((login) => login.password == password, orElse: () => kept);
  var out = kept.copyWith(
    name: text['name'] ?? kept.name,
    username: text.containsKey('username') ? text['username'] ?? unset : keep,
    password: text.containsKey('password') ? password ?? unset : keep,
    note: text.containsKey('note') ? text['note'] ?? unset : keep,
    passwordChangedAt: text.containsKey('password') ? pickedPassword.passwordChangedAt ?? unset : keep,
  );
  // With rules on any copy the result is read by its `uris`, so an address held in `urls` alone has to be among them
  final withRules = [kept, ...others].any((login) => login.uris != null);
  final rules = mergeRules([
    for (final login in [kept, ...others]) withRules ? _addressRules(login) : login.rules,
  ]);
  final sites = websitesOf(rules);
  out = out.copyWith(websites: sites.websites ?? unset, uris: sites.uris ?? unset);
  // Where no copy has rules, the full addresses are in `urls` alone, whether or not a host needs `uris` to be held
  if ((sites.uris == null || !withRules) && others.isNotEmpty) out = _joinedUrls(out, [kept, ...others]);
  final tags = <String>{...?kept.tags, for (final login in others) ...?login.tags}.toList();
  out = out.copyWith(tags: tags.isEmpty ? unset : tags, pinned: joined.any((login) => login.isPinned) ? true : keep);
  // A login the kept one doesn't link to a code keeps the link of the copy that goes (the newest first): the link is not lost
  if (kept.accountId == null) {
    for (final login in every) {
      if (login.accountId != null) {
        out = out.copyWith(accountId: login.accountId);
        break;
      }
    }
  }
  // No password is lost: the ones not kept become previous passwords, the newest change first
  final lost = <String>{
    if (kept.password != null) kept.password!,
    for (final login in readable)
      if (login.password != null) login.password!,
  }..remove(out.password);
  var i = 0;
  for (final old in lost) {
    out = out.keepingPrevious(old, now - i++);
  }
  for (final login in [kept, ...readable]) {
    for (final previous in login.previousPasswords ?? const <PreviousPassword>[]) {
      out = out.keepingPrevious(previous.password, previous.until);
    }
  }
  return out;
}

/// How narrow a website rule is, the narrowest first, as design 6 has them: never, exact, starts
/// with, host, base domain, then the default.
int _narrowness(WebsiteRule rule) => switch (rule.match) {
  WebsiteMatch.never => 0,
  WebsiteMatch.exact => 1,
  WebsiteMatch.startsWith => 2,
  WebsiteMatch.host => 3,
  WebsiteMatch.baseDomain => 4,
  null => 5,
  _ => 6,
};

/// The websites of every list in [lists], each address once, in the order they first appear. One
/// address with two rules keeps the narrower. A regular expression, or a rule this version
/// doesn't know, stays as it is and is not joined with another.
List<WebsiteRule> mergeRules(Iterable<List<WebsiteRule>> lists) {
  final out = <WebsiteRule>[];
  final place = <String, int>{};
  for (final rules in lists) {
    for (final rule in rules) {
      final joinable = rule.isKnown && rule.match != WebsiteMatch.regularExpression;
      if (!joinable) {
        if (!out.contains(rule)) {
          out.add(rule);
        }
        continue;
      }
      final at = place[rule.uri];
      if (at == null) {
        place[rule.uri] = out.length;
        out.add(rule);
      } else if (_narrowness(rule) < _narrowness(out[at])) {
        out[at] = rule;
      }
    }
  }
  return out;
}

/// The name a merge record gives each kind of item, and what reads it back.
String mergeKindOf(Object item) => switch (item) {
  OtpAccount() => 'account',
  BackupService() => 'service',
  SecureNote() => 'note',
  Passkey() => 'passkey',
  VaultKey() => 'key',
  Contact() => 'contact',
  Login() => 'login',
  PaymentCard() => 'card',
  Identity() => 'identity',
  VaultFile() => 'file',
  _ => throw ArgumentError.value(item, 'item', 'is not an item a merge keeps'),
};

/// [item] as the vault keeps it.
Map<String, Object?> mergeJsonOf(Object item) => switch (item) {
  final OtpAccount item => item.toJson(),
  final BackupService item => item.toJson(),
  final SecureNote item => item.toJson(),
  final Passkey item => item.toJson(),
  final VaultKey item => item.toJson(),
  final Contact item => item.toJson(),
  final Login item => item.toJson(),
  final PaymentCard item => item.toJson(),
  final Identity item => item.toJson(),
  final VaultFile item => item.toJson(),
  _ => throw ArgumentError.value(item, 'item', 'is not an item a merge keeps'),
};

/// The item of kind [kind] (`mergeKindOf`) that [json] holds; null for a kind this version doesn't know.
Object? mergeItemOf(String kind, Map<String, Object?> json) => switch (kind) {
  'account' => OtpAccount.fromJson(json),
  'service' => BackupService.fromJson(json),
  'note' => SecureNote.fromJson(json),
  'passkey' => Passkey.fromJson(json),
  'key' => VaultKey.fromJson(json),
  'contact' => Contact.fromJson(json),
  'login' => Login.fromJson(json),
  'card' => PaymentCard.fromJson(json),
  'identity' => Identity.fromJson(json),
  'file' => VaultFile.fromJson(json),
  _ => null,
};

/// How long Undo merge stays offered.
const mergeUndoDays = 30;

/// What the answers hold of merges and dismissals, read and changed as values.
extension MergeAnswers on DedupAnswers {
  /// The merge records this version reads, oldest first. One a later version wrote that doesn't
  /// read stays in [merges] and is left alone.
  List<MergeRecord> get mergeRecords => [for (final json in merges) ?MergeRecord.fromJson(json)];

  /// These answers with the group [key] dismissed (`DuplicateGroup.key`).
  DedupAnswers withDismissed(String key) =>
      dismissed.contains(key) ? this : DedupAnswers(dismissed: [...dismissed, key], merges: merges, extra: extra);

  /// These answers with [record] added.
  DedupAnswers withMerge(MergeRecord record) => DedupAnswers(dismissed: dismissed, merges: [...merges, record.toJson()], extra: extra);

  /// These answers without the record with [id].
  DedupAnswers withoutMerge(String id) => DedupAnswers(
    dismissed: dismissed,
    merges: [
      for (final json in merges)
        if (MergeRecord.fromJson(json)?.id != id) json,
    ],
    extra: extra,
  );

  /// These answers without the records Undo is no longer offered for at [now] (epoch ms). A record
  /// that doesn't read stays.
  DedupAnswers pruned(int now) => DedupAnswers(
    dismissed: dismissed,
    merges: [
      for (final json in merges)
        if (MergeRecord.fromJson(json)?.undoable(now) ?? true) json,
    ],
    extra: extra,
  );
}

/// What a merge did, kept so Undo can put it back (design 7): the kept item and the removed ones as
/// they were, and the logins that were linked to a code that went, as they were. Written before
/// anything else is changed, so a merge that stopped half way can be repaired.
final class MergeRecord {
  const MergeRecord({
    required this.id,
    required this.at,
    required this.kind,
    required this.kept,
    required this.removed,
    this.relinked = const [],
    this.relinkUndo = const [],
    this.extra = const {},
  });

  /// Reads a stored record; null for anything else.
  static MergeRecord? fromJson(Object? json) {
    if (json is! Map) {
      return null;
    }
    final id = json['id'];
    final at = json['at'];
    final kind = json['kind'];
    final kept = json['kept'];
    final removed = json['removed'];
    final relinked = json['relinked'];
    if (id is! String || at is! int || kind is! String || kept is! Map || removed is! List) {
      return null;
    }
    Map<String, Object?> object(Object? value) => Map<String, Object?>.from(value! as Map);
    return MergeRecord(
      id: id,
      at: at,
      kind: kind,
      kept: object(kept),
      removed: [
        for (final item in removed)
          if (item is Map) object(item),
      ],
      relinked: relinked is List
          ? [
              for (final item in relinked)
                if (item is Map) object(item),
            ]
          : const [],
      relinkUndo: [
        if (json['relinkUndo'] case final List<Object?> steps)
          for (final step in steps) ?RelinkUndo.tryFromJson(step),
      ],
      extra: extraKeys(Map<String, Object?>.from(json), const {'id', 'at', 'kind', 'kept', 'removed', 'relinked', 'relinkUndo'}),
    );
  }

  final String id;

  /// Epoch ms the merge was made.
  final int at;

  /// `mergeKindOf` the items.
  final String kind;

  /// The item that stayed, before the merge.
  final Map<String, Object?> kept;

  /// The items that went.
  final List<Map<String, Object?>> removed;

  /// The logins that were relinked to the code that stayed, before the merge.
  final List<Map<String, Object?>> relinked;

  /// What the merge wrote on the other entries (`MergeRelink.undo`): their links, `linkedLoginId` and `accountId`, before and after,
  /// which `undoRelink` puts back where the entry still holds what was written. Absent from a record made before it.
  final List<RelinkUndo> relinkUndo;

  /// Keys this version doesn't know, kept as they were.
  final Map<String, Object?> extra;

  /// What the kept item was called: its name, issuer, service name or title, or empty.
  String get label {
    for (final key in const ['name', 'issuer', 'serviceName', 'title']) {
      final value = kept[key];
      if (value is String && value.isNotEmpty) {
        return value;
      }
    }
    return '';
  }

  /// Whether Undo is still offered at [now] (epoch ms).
  bool undoable(int now) => now - at < const Duration(days: mergeUndoDays).inMilliseconds;

  Map<String, Object?> toJson() => {
    'id': id,
    'at': at,
    'kind': kind,
    'kept': kept,
    'removed': removed,
    'relinked': relinked,
    if (relinkUndo.isNotEmpty) 'relinkUndo': [for (final step in relinkUndo) step.toJson()],
    ...extra,
  };
}

/// What Undo merge puts back (design 7), worked out from the record and the items the vault holds now, so that nothing the person
/// did since the merge is overwritten without their say:
///
/// - the items that went come back as they were, unless the vault holds one with that id again;
/// - a login the merge relinked to the code that stayed gets only its `accountId` back, and only while it still points at that code:
///   a login edited since, or linked elsewhere, keeps what it holds;
/// - the item that stayed goes back to what it was before the merge, which loses any change made to it since. [keptEdited] says it was
///   changed after the merge (its change time is later than [MergeRecord.at], which the merge stamped it with), and the caller asks first.
class MergeUndo {
  const MergeUndo({
    required this.kept,
    required this.keptEdited,
    required this.keptGone,
    required this.removed,
    required this.relinks,
    this.relinkUndo = const [],
  });

  /// The item that stayed, as it was before the merge.
  final Object kept;

  /// The item that stayed was changed after the merge.
  final bool keptEdited;

  /// The item that stayed is no longer in the vault.
  final bool keptGone;

  /// The items that went, as they were, which the vault doesn't hold now.
  final List<Object> removed;

  /// Login id to the `accountId` it had before the merge, for the logins that still point at the code that stayed.
  final Map<String, String> relinks;

  /// What the merge wrote on the other entries, for `undoRelink`; empty for a record made before it was kept.
  final List<RelinkUndo> relinkUndo;
}

/// The plan to undo [record], or null when the record's items can't be read. [find] gives the item the vault holds with an id, or null.
MergeUndo? planUndo(MergeRecord record, {required Object? Function(String id) find}) {
  final kept = mergeItemOf(record.kind, record.kept);
  if (kept is! VaultEntry<Object?>) return null;
  final removed = <Object>[
    for (final json in record.removed)
      if (mergeItemOf(record.kind, json) case final VaultEntry<Object?> item when find(item.id) == null) item,
  ];
  final now = find(kept.id);
  final relinks = <String, String>{};
  for (final json in record.relinked) {
    final before = Login.fromJson(json);
    final held = find(before.id);
    final link = before.accountId;
    if (held is Login && link != null && held.accountId == kept.id) {
      relinks[before.id] = link;
    }
  }
  return MergeUndo(
    kept: kept,
    keptEdited: now is VaultEntry<Object?> && now.changedAt > record.at,
    keptGone: now == null,
    removed: removed,
    relinks: relinks,
    relinkUndo: record.relinkUndo,
  );
}
