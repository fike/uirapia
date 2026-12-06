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
