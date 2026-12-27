// Bug 2: scaffolding must NOT be stripped while something still references it.
// One decoder call has a constant index (substituted); another has a runtime
// argument that cannot be resolved, so the decoder stays live and must be kept.
function _0xarr() {
  const a = ['https://example.com/a', 'hello world', 'POST', 'world', 'foo', 'bar', 'baz'];
  _0xarr = function () { return a; };
  return _0xarr();
}
function _0xdec(i) {
  const arr = _0xarr();
  return arr[i];
}
(function (a, t) {
  while (!![]) {
    try { if (t === 1) break; else a.push(a.shift()); }
    catch (e) { a.push(a.shift()); }
  }
}(_0xarr, 1));

function run(x) {
  console.log(_0xdec(0x0));
  return _0xdec(x);
}
run(0x1);
