// Bug 1: auto entry-point detection.
// `never` is defined but referenced by nobody -> dead.
// `ping`/`pong` are a cycle reached from the top-level `ping(3)` -> alive.
function never() { return 1; }

function ping(n) { return n > 0 ? pong(n - 1) : 0; }
function pong(n) { return n > 0 ? ping(n - 1) : 0; }

ping(3);
