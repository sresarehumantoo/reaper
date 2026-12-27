// Benign strings, but shaped like an obfuscator.io string array whose rotator
// IIFE never terminates. The isolated decoder worker boots this and hangs, so
// the decode step fails. Triage must surface that failure and floor the verdict
// at unknown rather than reporting clean. (The loop runs only inside the
// sandboxed worker, never in-process.)
function _0xarr() {
  const a = ['alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf'];
  _0xarr = function () { return a; };
  return _0xarr();
}
function _0xdec(idx, _k) {
  const arr = _0xarr();
  return arr[idx];
}
(function (arr, _target) {
  const a = arr();
  while (true) {
    a.push(a.shift());
  }
}(_0xarr, 7));
