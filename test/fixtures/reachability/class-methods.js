// Bug 4: calls made from a class method body and a class-field initializer
// must produce call edges. Under `--entry main`, `helper` (method) and
// `fieldHelper` (field initializer) are both reached via `new Service()`.
function helper() { return 1; }
function fieldHelper() { return 2; }

class Service {
  tag = fieldHelper();
  run() { return helper(); }
}

function main() {
  const s = new Service();
  return s.run();
}

main();
