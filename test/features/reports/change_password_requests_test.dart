@TestOn('vm')
library;

import 'package:kemlock_core/features/reports/change_password_requests.dart';
import 'package:kemlock_core/features/spaces/space_scope.dart';
import 'package:kemlock_core/features/sync/kemlock/km_space_reports_api.dart';
import 'package:kemlock_core/models/login.dart';
import 'package:test/test.dart';

const _space = '3f2c9a71-e4b0-4856-8a00-000000000001';
const _a = '3f2c9a71-e4b0-4856-8a00-0000000000a1';
const _b = '3f2c9a71-e4b0-4856-8a00-0000000000b2';
const _member = '3f2c9a71-e4b0-4856-8a00-000000000003';

Login _login(String id, {String? password = 'old', int? changedAt}) =>
    Login(id: id, name: id, password: password, addedAt: 1, passwordChangedAt: changedAt);

KmChangePasswordRequest _request(String item, {int at = 1800000000}) =>
    KmChangePasswordRequest(itemId: item, requestedAt: at, requestedBy: _member);

void main() {
  group('an edit', () {
    test('that changes the password clears the request on its item, and only that one', () {
      final requests = [_request(_a), _request(_b)];
      final cleared = requestsClearedByEdit(
        requests: requests,
        before: _login(_a),
        after: _login(_a, password: 'new'),
        space: _space,
      );
      expect(cleared, [_request(_a)]);
    });

    test('that changes another field leaves the request', () {
      final after = Login(id: _a, name: 'Renamed', password: 'old', addedAt: 1);
      expect(requestsClearedByEdit(requests: [_request(_a)], before: _login(_a), after: after, space: _space), isEmpty);
    });

    test('that adds or removes the password counts as a change; a missing password and an empty one are the same', () {
      expect(passwordChangedByEdit(_login(_a, password: null), _login(_a, password: 'new')), isTrue);
      expect(passwordChangedByEdit(_login(_a), _login(_a, password: null)), isTrue);
      expect(passwordChangedByEdit(_login(_a, password: null), _login(_a, password: '')), isFalse);
      expect(passwordChangedByEdit(_login(_a), _login(_a)), isFalse);
    });

    test('of an item that is new changes nothing', () {
      expect(passwordChangedByEdit(null, _login(_a)), isFalse);
      expect(requestsClearedByEdit(requests: [_request(_a)], before: null, after: _login(_a), space: _space), isEmpty);
    });

    test('of an item with no request clears nothing', () {
      expect(
        requestsClearedByEdit(
          requests: [_request(_b)],
          before: _login(_a),
          after: _login(_a, password: 'new'),
          space: _space,
        ),
        isEmpty,
      );
      expect(
        requestsClearedByEdit(
          requests: const [],
          before: _login(_a),
          after: _login(_a, password: 'new'),
          space: _space,
        ),
        isEmpty,
      );
    });

    test('finds the request of an entry whose id is not a UUID by the server id it goes by', () {
      const entry = 'old-webdav-entry';
      final item = serverItemUuid(entry, _space);
      expect(item, isNot(entry));
      final cleared = requestsClearedByEdit(
        requests: [_request(item.toUpperCase())],
        before: _login(entry),
        after: _login(entry, password: 'new'),
        space: _space,
      );
      expect(cleared, hasLength(1), reason: 'the server\'s id is compared in lower case');
      expect(requestItemId(entry, _space), item);
    });
  });

  group('the fallback rule', () {
    test('clears when passwordChangedAt, in ms, is after requestedAt, in seconds times 1000', () {
      final request = _request(_a, at: 1800000000);
      expect(passwordChangedAfterRequest(request, _login(_a, changedAt: 1800000000001)), isTrue);
      expect(passwordChangedAfterRequest(request, _login(_a, changedAt: 1800000000000)), isFalse, reason: 'the same instant is not after');
      expect(passwordChangedAfterRequest(request, _login(_a, changedAt: 1799999999999)), isFalse);
      // A time in seconds read as ms would be long before the request, and one in ms read as seconds long after
      expect(passwordChangedAfterRequest(request, _login(_a, changedAt: 1800000000)), isFalse);
    });

    test('never clears a login with no passwordChangedAt', () {
      expect(passwordChangedAfterRequest(_request(_a), _login(_a)), isFalse);
    });

    test('over a space\'s logins gives the requests whose login changed its password since, and leaves the others', () {
      final requests = [_request(_a, at: 1800000000), _request(_b, at: 1800000000), _request('3f2c9a71-e4b0-4856-8a00-0000000000c3')];
      final cleared = requestsClearedByDate(
        requests: requests,
        logins: [_login(_a, changedAt: 1800000100000), _login(_b, changedAt: 1700000000000)],
        space: _space,
      );
      expect(cleared, [requests.first]);
    });
  });

  group('the banner', () {
    test('has the request of each entry that has one, by entry id', () {
      final requests = [_request(_a), _request(_b, at: 5)];
      final byEntry = requestsByEntryId(requests: requests, entryIds: [_a, 'no-request', _b], space: _space);
      expect(byEntry.keys, [_a, _b]);
      expect(byEntry[_b]!.requestedAt, 5);
    });

    test('has none when there are no requests', () {
      expect(requestsByEntryId(requests: const [], entryIds: [_a], space: _space), isEmpty);
    });
  });
}
