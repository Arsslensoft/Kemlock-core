import 'dart:async';

import 'preferences_interface.dart';

/// Every key the app stores starts with this.
const storagePrefix = 'backmycodes_';

/// The phone's storage refused a write (it is full, say): what memory holds under [keys] hasn't reached it, and a
/// restart would find the older values, or none.
class StorageWriteError implements Exception {
  const StorageWriteError(this.keys, this.cause);

  final List<String> keys;

  /// What the storage said of one of them.
  final Object cause;

  @override
  String toString() => 'StorageWriteError(${keys.join(', ')}): $cause';
}

/// Key-value storage for the vaults and settings, as `persist.ts` kept it.
///
/// Reads are synchronous: [open] loads every `backmycodes_` key before the
/// first frame, and each write lands in memory at once and in the phone's
/// storage in the background, in order. A write that fails is logged and
/// the ones after it still run; [flush] then says so.
class KeyValueStore {
  KeyValueStore._(this._backend, this._memory, this._onSaveError);

  /// Loads what the phone holds. [onSaveError] hears each write that fails (the app passes `debugPrint` through it);
  /// without it only [flush] says so.
  static Future<KeyValueStore> open(PreferencesBackend backend, {void Function(Object error)? onSaveError}) async {
    final all = await backend.readAll();
    final memory = <String, String>{
      for (final MapEntry(:key, :value) in all.entries)
        if (key.startsWith(storagePrefix)) key: value,
    };
    return KeyValueStore._(backend, memory, onSaveError);
  }

  /// A store in memory, for tests.
  factory KeyValueStore.memory([Map<String, String> values = const {}]) => KeyValueStore._(MemoryPreferences(values), {...values}, null);

  final PreferencesBackend _backend;
  final Map<String, String> _memory;
  final void Function(Object error)? _onSaveError;
  final Map<String, List<void Function()>> _listeners = {};
  Future<void> _pending = Future.value();

  /// Writes queued and not yet done.
  var _writing = 0;

  /// The keys whose last write failed, with what the storage said.
  final _unsaved = <String, Object>{};

  String? getItem(String key) => _memory[key];

  void setItem(String key, String value) {
    _memory[key] = value;
    _queue(key, () => _backend.set(key, value));
    _notify(key);
  }

  void removeItem(String key) {
    if (_memory.remove(key) == null) return;
    _queue(key, () => _backend.remove(key));
    _notify(key);
  }

  /// Every stored key of this app, in the order they were first stored.
  List<String> storedKeys() => _memory.keys.toList();

  /// Resolves once every write so far has reached the phone's storage, and throws a [StorageWriteError] when one
  /// didn't: what says a change is kept (a sync's list of known ids, a commit) must not be written after it. A write
  /// that failed is tried once more first, with what memory holds now; a key stays unsaved until a write of it succeeds.
  Future<void> flush() async {
    await _pending;
    if (_unsaved.isEmpty) return;
    for (final key in [..._unsaved.keys]) {
      final value = _memory[key];
      _queue(key, () => value == null ? _backend.remove(key) : _backend.set(key, value));
    }
    await _pending;
    if (_unsaved.isNotEmpty) throw StorageWriteError([..._unsaved.keys], _unsaved.values.first);
  }

  /// Calls [onChange] after each write to [key]; returns the call that stops it.
  void Function() listen(String key, void Function() onChange) {
    final list = _listeners.putIfAbsent(key, () => []);
    list.add(onChange);
    return () => list.remove(onChange);
  }

  void _queue(String key, Future<void> Function() write) {
    Future<void> run() => Future.sync(write)
        .then<void>((_) {
          _unsaved.remove(key);
        })
        .catchError((Object error, StackTrace stack) {
          _unsaved[key] = error;
          _onSaveError?.call(error);
        });
    // With nothing under way the write starts now, rather than after a chain that has finished,
    // which may belong to another zone (a test's real one) that [flush] would then wait on.
    _writing++;
    _pending = (_writing == 1 ? run() : _pending.then((_) => run())).whenComplete(() => _writing--);
  }

  void _notify(String key) {
    for (final listener in [...?_listeners[key]]) {
      listener();
    }
  }
}
