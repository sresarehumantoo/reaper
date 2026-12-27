export const compute = function computeImpl(n) {
  return n * 2;
};

export const list = [1, 2, 3].map(function doubler(x) {
  return x + x;
});
