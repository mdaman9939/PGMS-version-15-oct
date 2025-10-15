<?php
session_start();

// Database Configuration
define('DB_HOST', '127.0.0.1');
define('DB_PORT', 3307); // Add custom MySQL port
define('DB_USER', 'root');        
define('DB_PASS', 'Bhopal@0786'); 
define('DB_NAME', 'pgms');
define('UPLOAD_DIR', __DIR__ . '/../uploads/');


// ✅ JWT Secret Key (Change this to a strong random string)
define('JWT_SECRET', 'pgms-super-secret-key-2024-change-this-in-production');

// Ensure upload directory exists and is writable
if (!file_exists(UPLOAD_DIR)) {
    mkdir(UPLOAD_DIR, 0755, true);
}

try {
    $pdo = new PDO(
        "mysql:host=" . DB_HOST . ";port=" . DB_PORT . ";dbname=" . DB_NAME . ";charset=utf8mb4",
        DB_USER,
        DB_PASS
    );
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
} catch (PDOException $e) {
    // Show actual error message for debugging
    http_response_code(500);
    die(json_encode(['error' => 'Database connection failed', 'details' => $e->getMessage()]));
}

// Global PDO instance
$GLOBALS['pdo'] = $pdo;

function isLoggedIn() {
    return isset($_SESSION['user_id']);
}

function getCurrentUser() {
    return $_SESSION['user'] ?? null;
}

function requireLogin() {
    if (!isLoggedIn()) {
        http_response_code(401);
        die(json_encode(['error' => 'Unauthorized']));
    }
}

function sendJsonResponse($data, $status = 200) {
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($data);
    exit;
}

function validateInput($data) {
    $data = trim($data);
    $data = stripslashes($data);
    $data = htmlspecialchars($data);
    return $data;
}

// Optional: Quick test snippet (uncomment to test connection)
// sendJsonResponse(['success' => true, 'message' => 'Database connected successfully']);
?>
