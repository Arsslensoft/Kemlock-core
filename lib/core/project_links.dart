/// Where the app points people for the project itself (openspec: add-fdroid-release).
library;

/// The published source repository.
const sourceRepository = 'https://github.com/Arsslensoft/Klavidor';

/// The page that says how to check a build against the source, in the repo.
final reproducibleBuildsPage = Uri.parse('$sourceRepository/blob/main/docs/reproducible-builds.md');

/// The free build's "Support Klavidor" page. A placeholder until the owner
/// gives its address (add-fdroid-release, task 6.2).
final supportPage = Uri.parse('$sourceRepository#support');
