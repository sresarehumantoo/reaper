// Bug 2: a top-level call seeds a mutually recursive cycle.
// Both `a` and `b` are alive because `a` runs at load.
function a(n) { return n > 0 ? b(n - 1) : 0; }
function b(n) { return n > 0 ? a(n - 1) : 0; }

a(4);
