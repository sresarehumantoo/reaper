// Bug 3: matching must key on Babel bindings, not names.
//   - `B(e){ return e(0x2); }` must survive: its `e` is a parameter, not the
//     decoder alias `e` declared in `other`.
//   - `title`'s local `var w = ...` must survive even though a wrapper named `w`
//     exists at the top level.
function _0xarr() {
  const a = ['https://example.com/a', 'hello world', 'POST', 'world', 'foo', 'bar', 'baz'];
  _0xarr = function () { return a; };
  return _0xarr();
}
function _0xdec(i) {
  const arr = _0xarr();
  return arr[i];
}

function w(a) { return _0xdec(a); }

function other() {
  var e = _0xdec;
  return e(0x0);
}
function B(e) {
  return e(0x2);
}
function title() {
  var w = 'local-title';
  return w;
}
console.log(w(0x1), other(), B(function (n) { return n; }), title());
