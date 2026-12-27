// Bug 1: direct calls to the root decoder (obfuscator.io stringArrayWrappersCount:0).
// There are no wrappers or aliases; the decoder is called straight with constant
// indices. The strings must be recovered and the scaffolding stripped.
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

function run() {
  fetch(_0xdec(0x0), { 'method': _0xdec(0x2) });
  console.log(_0xdec(0x1));
}
run();
