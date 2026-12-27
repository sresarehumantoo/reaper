// Bug 3: two scopes each define `t`. Only the second calls `helper`.
// Under `--entry t` the call graph must merge both definitions, otherwise
// `helper` looks dead.
function wrapFirst() {
  function t() { return 1; }
  return t();
}

function wrapSecond() {
  function t() { return helper(); }
  return t();
}

function helper() { return 42; }
