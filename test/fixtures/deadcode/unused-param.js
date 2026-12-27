export function handler(req, res) {
  return res.send('ok');
}

export function guarded() {
  try {
    risky();
  } catch (err) {
    return 'failed';
  }
}
