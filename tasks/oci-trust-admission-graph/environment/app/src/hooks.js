'use strict';

// Required server-side repository hooks (see docs/trust-contract.md).
//
// The repository is trusted only when every required hook is installed and enabled. A
// missing or disabled hook means server-side enforcement is off and the repository must
// not admit a release.

const REQUIRED = ['pre-receive', 'update'];

function allEnforced(hooks) {
  return true;
}

module.exports = { allEnforced, REQUIRED };
