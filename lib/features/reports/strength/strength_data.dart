/// The data the strength estimator (docs/security-reports.md §5) reads: the ranked word lists and the keyboard
/// adjacency graphs of `data/reports/strength_data.json`.
///
/// Nothing here touches `dart:io`: a client loads the JSON its own way and passes the decoded map to
/// [StrengthData.fromJson].
library;

/// The `format` label the data file carries.
const String strengthDataFormat = 'kemlock-strength-data';

/// The data file version this code reads.
const int strengthDataVersion = 1;

/// Ranks each word of [ordered] from 1, as zxcvbn's `build_ranked_dict` does. A word that appears twice keeps the
/// rank of its last place.
Map<String, int> buildRankedDict(List<String> ordered) {
  final result = <String, int>{};
  var i = 1;
  for (final word in ordered) {
    result[word] = i;
    i += 1;
  }
  return result;
}

/// A word list with each word's rank (1 is the most common).
class RankedDictionary {
  RankedDictionary(this.name, List<String> ordered) : ranks = buildRankedDict(ordered), maxLength = _longest(ordered);

  /// The list's name (`passwords`, `surnames`, `user_inputs`, …).
  final String name;

  /// Word to rank.
  final Map<String, int> ranks;

  /// The length, in UTF-16 code units, of the longest word. A longer slice of a password cannot be in the list, so the
  /// matcher stops there instead of looking up every slice.
  final int maxLength;

  static int _longest(List<String> words) {
    var longest = 0;
    for (final word in words) {
      if (word.length > longest) longest = word.length;
    }
    return longest;
  }
}

/// The word lists and keyboard graphs the estimator needs. Build it once per client and pass it to every
/// `estimateStrength` call: the ranked dictionaries and the graph statistics are made on first use and kept.
class StrengthData {
  /// [frequencyLists] maps a list's name to its words, most common first. [adjacencyGraphs] maps a keyboard's name
  /// (`qwerty`, `dvorak`, `keypad`, `mac_keypad`) to its graph: a key to its neighbours, `null` where there is none.
  ///
  /// Throws a [FormatException] when the `qwerty` or the `keypad` graph is missing or empty (the estimator derives
  /// its statistics from them).
  StrengthData({required Map<String, List<String>> frequencyLists, required Map<String, Map<String, List<String?>>> adjacencyGraphs})
    : frequencyLists = Map.unmodifiable(frequencyLists),
      adjacencyGraphs = Map.unmodifiable(adjacencyGraphs) {
    for (final name in const ['qwerty', 'keypad']) {
      final graph = adjacencyGraphs[name];
      if (graph == null || graph.isEmpty) {
        throw FormatException('strength data has no "$name" adjacency graph');
      }
    }
  }

  /// Reads the decoded `strength_data.json`. Throws a [FormatException] when it is not that file, or is not
  /// version [strengthDataVersion].
  factory StrengthData.fromJson(Map<Object?, Object?> json) {
    if (json['format'] != strengthDataFormat) {
      throw const FormatException('not a kemlock-strength-data file');
    }
    if (json['version'] != strengthDataVersion) {
      throw FormatException('unsupported kemlock-strength-data version: ${json['version']}');
    }
    final lists = json['frequencyLists'];
    final graphs = json['adjacencyGraphs'];
    if (lists is! Map || graphs is! Map) {
      throw const FormatException('strength data lacks frequencyLists or adjacencyGraphs');
    }
    final frequencyLists = <String, List<String>>{};
    for (final entry in lists.entries) {
      final Object? name = entry.key;
      final Object? words = entry.value;
      if (name is! String || words is! List) {
        throw const FormatException('frequencyLists is malformed');
      }
      frequencyLists[name] = [for (final word in words) word as String];
    }
    final adjacencyGraphs = <String, Map<String, List<String?>>>{};
    for (final entry in graphs.entries) {
      final Object? name = entry.key;
      final Object? graph = entry.value;
      if (name is! String || graph is! Map) {
        throw const FormatException('adjacencyGraphs is malformed');
      }
      final keys = <String, List<String?>>{};
      for (final key in graph.entries) {
        final Object? char = key.key;
        final Object? neighbours = key.value;
        if (char is! String || neighbours is! List) {
          throw const FormatException('adjacencyGraphs is malformed');
        }
        keys[char] = [for (final neighbour in neighbours) neighbour as String?];
      }
      adjacencyGraphs[name] = keys;
    }
    return StrengthData(frequencyLists: frequencyLists, adjacencyGraphs: adjacencyGraphs);
  }

  /// A list's name to its words, most common first.
  final Map<String, List<String>> frequencyLists;

  /// A keyboard's name to its graph.
  final Map<String, Map<String, List<String?>>> adjacencyGraphs;

  /// The ranked dictionaries, in the order of [frequencyLists]. Made once.
  late final List<RankedDictionary> rankedDictionaries = [
    for (final entry in frequencyLists.entries) RankedDictionary(entry.key, entry.value),
  ];

  /// zxcvbn's `KEYBOARD_AVERAGE_DEGREE`: the average number of neighbours a `qwerty` key has.
  late final double keyboardAverageDegree = _averageDegree(adjacencyGraphs['qwerty']!);

  /// zxcvbn's `KEYPAD_AVERAGE_DEGREE`.
  late final double keypadAverageDegree = _averageDegree(adjacencyGraphs['keypad']!);

  /// zxcvbn's `KEYBOARD_STARTING_POSITIONS`: the number of keys on the `qwerty` graph.
  late final int keyboardStartingPositions = adjacencyGraphs['qwerty']!.length;

  /// zxcvbn's `KEYPAD_STARTING_POSITIONS`.
  late final int keypadStartingPositions = adjacencyGraphs['keypad']!.length;

  static double _averageDegree(Map<String, List<String?>> graph) {
    var average = 0.0;
    for (final neighbours in graph.values) {
      for (final neighbour in neighbours) {
        if (neighbour != null && neighbour.isNotEmpty) average += 1;
      }
    }
    return average / graph.length;
  }
}
