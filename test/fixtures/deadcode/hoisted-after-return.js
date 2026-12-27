export function run(x) {
  if (x) {
    return helper(x);
  }
  throw new Error('no x');

  function helper(v) {
    return v + 1;
  }

  var cached;
}

export function stillDead() {
  return 1;
  console.log('genuinely unreachable');
}
