// Bug 4: a reassigned index binding is not a constant and must not be inlined.
// `_0xdec(i)` where `i` was reassigned must NOT be decoded as its first value.
function _0xarr() {
  const a = ['https://example.com/a', 'hello world', 'POST', 'world', 'foo', 'bar', 'baz'];
  _0xarr = function () { return a; };
  return _0xarr();
}
function _0xdec(i) {
  const arr = _0xarr();
  return arr[i];
}

function run() {
  var i = 0x0;
  i = 0x1;
  console.log(_0xdec(i));
  console.log(_0xdec(0x2));
}
run();
