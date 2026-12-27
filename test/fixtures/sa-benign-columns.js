// Bug 7: benign code that merely has a string array and an index helper, but no
// self-rewriting array function, must not be treated as a string-array decoder.
function cols() {
  var list = ['id', 'name', 'email', 'age', 'city', 'zip'];
  return list;
}
function columnName(i) {
  var c = cols();
  return c[i];
}
console.log(columnName(3));
