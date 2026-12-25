/// The answers of reads that several parts of an app make close to each other ([KmReads]).
///
/// What a space shows is put together by parts that know nothing of each other: the sync of its items, the list of
/// spaces, its policies, its reports. Each reads the space and its chain again, and with ten spaces one unlock made
/// close to three hundred requests, more than a server takes from one device in a minute. The rest were refused, and a
/// login added meanwhile showed minutes later.
///
/// Pure Dart, no Flutter.
library;

/// Gives a read of a space the answer another one got a moment ago. One per host, for its account alone.
class KmReads {
  KmReads({this.clock = DateTime.now});

  final DateTime Function() clock;

  /// How long an answer is given again. The live socket tells of a change made elsewhere, and [forget] ends it at once.
  static const shared = Duration(seconds: 5);

  final _held = <String, _Read>{};

  /// Something changed, here or on another device: the next read asks the server.
  void forget() => _held.clear();

  /// The answer of [read], or the one an equal read ([key]) got no longer than [shared] ago or still waits for. A read
  /// that failed is no answer: whoever waited for it makes their own.
  Future<Object?> of(String key, Future<Object?> Function() read) async {
    final now = clock();
    _held.removeWhere((_, held) => held.answered && now.difference(held.asked) >= shared);
    if (_held[key] case final held?) {
      try {
        return await held.answer;
      } on Object {
        // The one who asked may have stopped, and its connection with it
      }
    }
    final mine = _Read(now, read());
    _held[key] = mine;
    try {
      return await mine.answer;
    } on Object {
      if (identical(_held[key], mine)) _held.remove(key);
      rethrow;
    } finally {
      mine.answered = true;
    }
  }

  /// Whether [KmReads] answers a `GET` of [route], under `/kem/v1`: the list of spaces, a space, its chain and the seals
  /// of a record.
  static bool shares(String route) => _shared.hasMatch(route);

  static final _shared = RegExp(r'^/spaces(/[^/]+(/chain(/\d+/seals)?)?)?$');

  /// Whether a request that isn't a `GET` may change what [KmReads] holds: anything of a space, or of the account whose
  /// keys the space's are sealed to. The items and lists a sync sends don't.
  static bool changes(String path) => path.contains('/spaces') || path.contains('/account');
}

class _Read {
  _Read(this.asked, this.answer);

  final DateTime asked;
  final Future<Object?> answer;
  bool answered = false;
}
