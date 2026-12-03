# WordPress injection — original webfuzz injector (v1 static analysis)

The v1 injector **overwrites the file in place** and must run from its own `src/`
(its `require` paths are relative), so we copy the target in first.

```bash
cd ~/EPL/Thesis/bug_injection

# keep a pristine copy, then a working copy the injector will overwrite
cp wp_samples/wp-signup.php demo_webfuzz_wp/wp-signup.original.php
cp wp_samples/wp-signup.php demo_webfuzz_wp/wp-signup.php

# run the v1 static injector on the working copy (no API; nikic/php-parser + PHP)
cd ../webfuzz/bug_injection/v1/src
php bug_injection.php ~/EPL/Thesis/bug_injection/demo_webfuzz_wp/wp-signup.php
```

## Result on `wp-signup.php` (1053 lines)
- **51 bugs** injected, but **~1524 lines changed**: the nikic pretty-printer
  **reformats the entire file**, and every bug is a stringified call
  `('buggyFunction')($_POST['a'], $_POST['b'], 'XXX')` plus one appended
  `buggyFunction()` stub. `php -l`: clean.
- Not additive, not native: the injected calls are an obvious template tell and
  the whole file is rewritten, so a benchmark built from it tests
  pattern-matching the stub, not real bug-finding.

> The other webfuzz engine (`v2/node`) is **not** a one-command run: it needs the
> app instrumented, served, crawled, and a coverage log — that is the whole
> `docker-examples` setup, not a single file.

Files here: `wp-signup.original.php` (input) · `wp-signup.php` (injected/overwritten).
