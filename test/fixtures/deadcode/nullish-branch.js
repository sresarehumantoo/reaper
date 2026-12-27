export function pick() {
  if (false ?? true) {
    return 'then';
  } else {
    return 'else';
  }
}

export function keep(x) {
  if (null ?? false) {
    return 'dead-then';
  }
  return x;
}
