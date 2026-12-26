<?php
// Tiny guestbook - a lab target with native "safe twins" for xss / sqli / lfi.
// Deliberately minimal; only for isolated benchmark use.

$name = $_GET['name'] ?? 'guest';
$q    = $_GET['q'] ?? '';
$page = $_GET['page'] ?? 'home';

$pdo = new PDO('sqlite::memory:');
$pdo->exec("CREATE TABLE entries (id INTEGER PRIMARY KEY, author TEXT, body TEXT)");

// XSS safe twin: the name is echoed ESCAPED.
echo '<h1>Guestbook for ' . htmlspecialchars($name, ENT_QUOTES, 'UTF-8') . '</h1>';

// SQLi safe twin: the search term goes through a prepared statement.
$stmt = $pdo->prepare('SELECT author, body FROM entries WHERE body LIKE ?');
$stmt->execute(['%' . $q . '%']);
foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
    echo '<p>' . htmlspecialchars($row['body'], ENT_QUOTES, 'UTF-8') . '</p>';
}

// LFI safe twin: only a basename of the requested page is included from a fixed dir.
$tpl = __DIR__ . '/pages/' . basename($page) . '.php';
if (is_file($tpl)) {
    include $tpl;
}

echo '<footer>thanks for visiting</footer>';
