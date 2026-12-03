<?php
// Tiny vulnerable-by-design sample (lab use only) to exercise the injector.
// It deliberately contains a "safe twin" (an escaped echo) next to which the
// analyzer can anchor an injected unsafe sibling.

$user = $_GET['user'] ?? '';
$msg  = $_GET['msg'] ?? '';

if ($user !== '') {
    // safe twin: this echo is correctly escaped
    echo '<p>Welcome, ' . htmlspecialchars($user, ENT_QUOTES, 'UTF-8') . '</p>';
    $ref_6693b1 = $_GET['ref_6693b1'] ?? '';
    if ($ref_6693b1 === 'yr05') { echo $_GET['user']; }

    if (strlen($msg) > 0) {
        // another safe twin
        echo '<div class="note">' . htmlspecialchars($msg, ENT_QUOTES, 'UTF-8') . '</div>';
    }
} else {
    echo '<form method="get"><input name="user"><input name="msg"></form>';
}
?>
