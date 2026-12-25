/// Where the app points people for the project itself (openspec: add-fdroid-release).
library;

/// The published source repository.
const sourceRepository = 'https://github.com/Arsslensoft/Klavidor';

/// The page that says how to check a build against the source, in the repo.
final reproducibleBuildsPage = Uri.parse('$sourceRepository/blob/main/docs/reproducible-builds.md');

/// Ways to support the project, in the repo's README: where the store build's
/// "Support Klavidor" row goes, as the stores refuse links to donations.
final supportPage = Uri.parse('$sourceRepository#support');

/// The donation form, on the project's GitHub Sponsors account: where the
/// free build's "Support Klavidor" row goes (add-fdroid-release, task 6.2).
final donationPage = Uri.parse('https://github.com/sponsors/Arsslensoft');
