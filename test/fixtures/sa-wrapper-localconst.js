// Bug 6: wrappers with a leading local const (object or alias) before the
// single return must be recognized.
function _0xarr() {
  const a = ['https://example.com/a', 'world', 'POST', 'hello world', 'foo', 'bar', 'baz'];
  _0xarr = function () { return a; };
  return _0xarr();
}
function _0xdec(o) {
  o = o - 0x0;
  const arr = _0xarr();
  return arr[o];
}

function wrapObj(a, b) {
  const _0xmap = { 'x': 0x0 };
  return _0xdec(a - _0xmap.x);
}
function wrapAlias(a) {
  const _0xd = _0xdec;
  return _0xd(a);
}
console.log(wrapObj(0x0, 1), wrapAlias(0x1));
