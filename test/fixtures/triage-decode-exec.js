// Benign payload text ("hello world"), but the shape is a loader: a base64
// decode whose result is handed straight to eval. Folding collapses the atob
// away, so the decode construct only survives in the raw (un-folded) form.
eval(atob("aGVsbG8gd29ybGQ="));
