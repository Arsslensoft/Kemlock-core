/// The answers of reads that several parts of an app make close to each other ([KmReads]).
///
/// What a space shows is put together by parts that know nothing of each other: the sync of its items, the list of
/// spaces, its policies, its reports. Each reads the space and its chain again, and with ten spaces one unlock made
/// close to three hundred requests, more than a server takes from one device in a minute. The rest were refused, and a
/// login added meanwhile showed minutes later.
///
/// Most changes are to items, and leave every space as it was. The list of spaces says so for all of them in one answer: it
/// names the last record of each chain. What was read of a space before is given again while its entry in the list is the
/// same.
///
/// Pure Dart, no Flutter.
library;

import 'dart:convert';

/// Gives a read of a space the answer another one got a moment ago. One per host, for its account alone.
class KmReads {
  KmReads({this.clock = DateTime.now});

  final DateTime Function() clock;

  /// How long an answer is given again. The live socket tells of a change made elsewhere, and [forget] ends it at once.
  static const shared = Duration(seconds: 5);

  /// How long the list of spaces vouches for the spaces that are as they were. Longer than [shared]: a slow phone takes a
  /// while to go through them.
  static const vouched = Duration(seconds: 30);

  /// How long an answer about a space is given again at most, however often the list vouches for it.
  static const kept = Duration(minutes: 5);

  final _held = <String, _Read>{};

  /// The last list of spaces that was answered, and what it said of each space with a chain.
  _Read? _list;
  var _listed = const <String, String>{};

  /// Something changed, here or on another device: the next read asks the server, or the list of spaces whether it has to.
  void forget() {
    for (final held in _held.values) {
      held.over = true;
    }
  }

  /// The answer of [read], or the one an equal read ([url], under [route]) of the same session ([token]) got no longer than
  /// [shared] ago or still waits for, or that the list of spaces says is still good. A read that failed is no answer:
  /// whoever waited for it makes their own.
  Future<Object?> of(String? token, String route, Uri url, Future<Object?> Function() read) async {
    final now = clock();
    final space = _shared.firstMatch(route)?.group(1)?.toLowerCase();
    // The token too: what one session was answered is never another's
    final key = '$token $url';
    _held.removeWhere((_, held) => held.answered && now.difference(held.asked) >= (held.standing == null ? shared : kept));
    if (_held[key] case final held? when _good(held, now, shared) || _unchanged(held, space, now)) {
      try {
        return await held.answer;
      } on Object {
        // The one who asked may have stopped, and its connection with it
      }
    }
    final mine = _Read(token, now, read(), _list?.token == token ? _listed[space] : null);
    _held[key] = mine;
    try {
      final answer = await mine.answer;
      if (space == null) _took(mine, answer);
      return answer;
    } on Object {
      if (identical(_held[key], mine)) _held.remove(key);
      rethrow;
    } finally {
      mine.answered = true;
    }
  }

  /// Whether [read] was asked less than [time] ago, with no change since.
  bool _good(_Read read, DateTime now, Duration time) => !read.over && now.difference(read.asked) < time;

  /// Whether the list of spaces, asked since the last change and no longer than [vouched] ago, has the same entry for [space] as when
  /// [held] was asked.
  bool _unchanged(_Read held, String? space, DateTime now) {
    final list = _list;
    return list != null &&
        list.token == held.token &&
        _good(list, now, vouched) &&
        held.standing != null &&
        held.standing == _listed[space];
  }

  /// Notes what the list of spaces says, and drops what was held of a space that isn't as it was, or of another session.
  void _took(_Read list, Object? answer) {
    if (_list case final last? when last.asked.isAfter(list.asked)) return;
    _list = list;
    _listed = {
      if (answer is List<Object?>)
        for (final entry in answer)
          // The number of its list of items goes up with them, and says nothing of what is held here
          if (entry case {'space': {'id': final String id}, 'chainHead': Map<String, Object?> _})
            id.toLowerCase(): jsonEncode({...entry}..remove('manifestCounter')),
    };
    final standings = {..._listed.values};
    _held.removeWhere(
      (_, held) => held.answered && held.standing != null && (held.token != list.token || !standings.contains(held.standing)),
    );
  }

  /// Whether [KmReads] answers a `GET` of [route], under `/kem/v1`: the list of spaces, a space, its chain and the seals
  /// of a record.
  static bool shares(String route) => _shared.hasMatch(route);

  static final _shared = RegExp(r'^/spaces(?:/([^/]+)(?:/chain(?:/\d+/seals)?)?)?$');

  /// Whether a request that isn't a `GET` may change what [KmReads] holds: anything of a space, or of the account whose
  /// keys the space's are sealed to. The items and lists a sync sends don't.
  static bool changes(String path) => path.contains('/spaces') || path.contains('/account');
}

class _Read {
  _Read(this.token, this.asked, this.answer, this.standing);

  final String? token;
  final DateTime asked;
  final Future<Object?> answer;

  /// What the last list of spaces before this read said of its space; null when it named no chain, or for another read.
  final String? standing;

  /// Something changed since it was asked.
  bool over = false;
  bool answered = false;
}
