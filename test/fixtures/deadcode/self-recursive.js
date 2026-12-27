export function used() {
  return 42;
}

function onlyCallsItself(n) {
  if (n <= 0) return 0;
  return onlyCallsItself(n - 1);
}

used();
