<?php
require_once __DIR__ . '/broadcast.php';

if (php_sapi_name() !== 'cli') {
    die("This script can only be run from the command line.");
}

if (file_exists(__DIR__ . '/.env')) {
    $lines = file(__DIR__ . '/.env', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($lines as $line) {
        if (strpos(trim($line), '#') === 0) continue;
        list($name, $value) = explode('=', $line, 2);
        $_ENV[$name] = $value;
        $_SERVER[$name] = $value;
        putenv("$name=$value");
    }
}

$channel = $argv[1] ?? 'default';
$messageBody = $argv[2] ?? 'A message from the CLI script at ' . date('H:i:s');

$payload = [
    'text' => "CLI: " . $messageBody,
    'sent_at' => date('c'),
];

echo "Attempting to broadcast to channel '{$channel}'...\n";

if (broadcast($channel, json_encode($payload))) {
    echo "Message sent successfully.\n";
} else {
    echo "Failed to send message. Check server logs for details.\n";
    exit(1);
}