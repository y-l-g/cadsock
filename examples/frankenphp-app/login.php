<?php
require_once __DIR__ . '/vendor/autoload.php';
use Firebase\JWT\JWT;

$input = json_decode(file_get_contents('php://input'), true);
$userId = $input['userId'] ?? null;

if (!$userId) {
    http_response_code(400);
    echo json_encode(['error' => 'User ID is required']);
    exit;
}

$secretKey = getenv('JWT_SECRET_KEY');
if (empty($secretKey)) {
    error_log('JWT_SECRET_KEY environment variable not set');
    http_response_code(500);
    echo json_encode(['error' => 'Server configuration error']);
    exit;
}

$issuedAt = time();
$expirationTime = $issuedAt + 3600;

$payload = [
    'iat' => $issuedAt,
    'exp' => $expirationTime,
    'sub' => $userId,
];

$token = JWT::encode($payload, $secretKey, 'HS256');

setcookie('AUTH_TOKEN', $token, [
    'expires' => $expirationTime,
    'path' => '/',
    'httponly' => true,
    'samesite' => 'Lax'
]);

http_response_code(200);
echo json_encode(['status' => 'success']);