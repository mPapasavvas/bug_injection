# WordPress injection — our Claude injector

Writes to `--out-dir`; the **input file is never modified**.

```bash
cd ~/EPL/Thesis/bug_injection

ANTHROPIC_API_KEY=$(cat ../.claude_api/api_key) \
  ../.venv/bin/python run.py wp_samples/wp-signup.php \
    --vuln xss --seed 5 --out-dir demo_claude_wp
```

(The `wp-signup.injected.*` files here are that run's output, reused to avoid a
second ~176 s / token spend; the command above reproduces them byte-for-byte via
`--seed 5`.)

## Result on `wp-signup.php` (1053 lines)
- **1 bug**, **5 lines changed** — additive; the other 1050 lines are byte-identical.
- Native WordPress idiom, placed next to WP's own escaped `esc_attr($user_email)`:

```php
<?php if ( isset( $_POST['signup_code'] ) && 'l2f9' === $_POST['signup_code'] ) : ?>
<input name="user_email" type="hidden" value="<?php echo $user_email; ?>" />
<?php endif; ?>
```

- Magic-gated (`signup_code=l2f9`): every normal request behaves exactly like
  stock WordPress. `php -l`: clean. Ground truth in `wp-signup.injected.json`.

## Side-by-side with webfuzz (`../demo_webfuzz_wp`)
| | webfuzz v1 | this tool |
|---|---|---|
| bugs | 51 | 1 |
| lines changed | ~1524 (whole file reformatted) | 5 (additive) |
| style | `('buggyFunction')($_POST[a],$_POST[b],'XXX')` stub | native `<?php if…: ?>` beside the real safe twin |
| `php -l` | clean | clean |

Files here: `wp-signup.php` (input) · `wp-signup.injected.php` · `wp-signup.injected.json`.
