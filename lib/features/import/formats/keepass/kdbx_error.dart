// Why a KeePass database could not be opened. A host shows its own message for each [KdbxProblem]; nothing of the file, the
// password or the key file is ever in an exception.

/// What went wrong opening a KeePass database or its XML export.
enum KdbxProblem {
  /// Not a KeePass database or a KeePass 2 XML file.
  unsupported,

  /// A KeePass 1 database (`.kdb`), which is another format.
  keePass1,

  /// A KDBX version Klavidor doesn't read (it reads 3.x and 4.x).
  version,

  /// A database encrypted with a cipher Klavidor doesn't have (Twofish, or one from a plugin); [KdbxException.detail] names it.
  cipher,

  /// A key derivation function Klavidor doesn't have.
  kdf,

  /// A database whose protected values use a stream cipher Klavidor doesn't have (ArcFour).
  innerStream,

  /// Neither a password nor a key file was given.
  credentialsMissing,

  /// The password or the key file doesn't open the database. (A database that also needs a Windows user account can't be opened.)
  wrongCredentials,

  /// The key file can't be read as a key file.
  keyFile,

  /// The database asks for more memory or time to open than Klavidor allows; [KdbxException.detail] says which.
  tooHeavy,

  /// The database, or what is inside it, is over the size Klavidor reads.
  tooLarge,

  /// The file is damaged or cut short.
  corrupt,

  /// The database opened and holds no entry Klavidor keeps.
  empty,
}

/// A KeePass database that can't be opened; [problem] says why.
class KdbxException implements Exception {
  const KdbxException(this.problem, [this.detail]);

  final KdbxProblem problem;

  /// A cipher or limit by name, for the problems that have one. Never a value from the file's secrets.
  final String? detail;

  @override
  String toString() => 'KdbxException(${problem.name}${detail == null ? '' : ', $detail'})';
}
