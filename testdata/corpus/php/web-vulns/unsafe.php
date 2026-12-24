<?php
// SPDX-License-Identifier: Apache-2.0

$rawName = $_GET['name'];
$alias = $rawName;
echo "Hello " . $alias;

$sql = "SELECT * FROM users WHERE id = " . $_POST['id'];
$pdo->query($sql);

exec("ping -c 1 " . $_COOKIE['host']);
unserialize($_POST['payload']);
include($_GET['page']);
$pdo->query("SELECT * FROM u WHERE id = {$req->get('id')}");
unserialize($_POST['raw'], ['allowed_classes' => true]);
$pdo->query("SELECT * FROM u WHERE id = " . escapeshellarg($_GET['id']));
$q->orderByRaw("name " . $_GET['sort']);
define('DB_PASSWORD', 'Sup3rS3cretPhpConstVal99!');
