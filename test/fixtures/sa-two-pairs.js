// Bug 5: a file may ship several array/decoder pairs. Both must be recovered.
function _0xa1() {
  const a = ['https://example.com/one', 'POST', 'x1', 'x2', 'x3', 'x4', 'x5'];
  _0xa1 = function () { return a; };
  return _0xa1();
}
function _0xd1(i) {
  const arr = _0xa1();
  return arr[i];
}
function _0xa2() {
  const b = ['hello world', 'two', 'y1', 'y2', 'y3', 'y4', 'y5'];
  _0xa2 = function () { return b; };
  return _0xa2();
}
function _0xd2(i) {
  const arr = _0xa2();
  return arr[i];
}
console.log(_0xd1(0x0), _0xd1(0x1), _0xd2(0x0), _0xd2(0x1));
