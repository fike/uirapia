<?php
// SPDX-License-Identifier: Apache-2.0

// exec($_GET['x']); and echo $_GET['x']; in comments must not trigger.
require_once __DIR__ . '/vendor/autoload.php';

$name = $_GET['name'] ?? 'guest';
echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');

$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');
$stmt->execute(['id' => $_POST['id']]);

$data = unserialize($raw, ['allowed_classes' => false]);
$cfg = __DIR__ . '/config.php';
require_once $cfg;
preg_replace('(hello)', 'hi', $name);
`ls -la`;
exec("ping -c 1 " . escapeshellarg($name));
$q->orderByRaw('created_at DESC');
$data2 = unserialize($raw, ['allowed_classes' => [stdClass::class]]);
define('DB_PASSWORD', getenv('DB_PASSWORD'));
