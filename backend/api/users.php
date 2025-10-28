<?php
require_once '../config/config.php';
require_once '../config/db.php';

header('Content-Type: application/json');

// ✅ CORS setup
function setCorsHeaders() {
    header("Access-Control-Allow-Origin: *");
    header("Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS");
    header("Access-Control-Allow-Headers: Content-Type, Authorization");
    header("Access-Control-Allow-Credentials: true");
}
setCorsHeaders();

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit();
}

// ✅ Token verification
function verifyAuthToken($token) {
    try {
        $parts = explode('.', $token);
        if (count($parts) !== 3) return false;

        list($header, $payload, $signature) = $parts;
        $validSig = hash_hmac('sha256', "$header.$payload", JWT_SECRET, true);
        $validSig = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($validSig));

        if ($validSig !== $signature) return false;

        $payloadJson = base64_decode(strtr($payload, '-_', '+/'));
        $data = json_decode($payloadJson, true);

        if (isset($data['exp']) && $data['exp'] < time()) return false;

        return $data;
    } catch (Exception $e) {
        return false;
    }
}

// ✅ Get user by ID
function getUserById($id) {
    global $pdo;
    $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
    $stmt->execute([$id]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);
    if ($user) unset($user['password']);
    return $user;
}

// ✅ Authenticate user from token
function authenticateByToken() {
    $headers = getallheaders();
    $authHeader = $headers['Authorization'] ?? $headers['authorization'] ?? '';

    if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
        $token = $matches[1];
        $data = verifyAuthToken($token);
        if ($data && isset($data['user_id'])) {
            $user = getUserById($data['user_id']);
            if ($user) return $user;
        }
    }
    sendJsonResponse(['error' => 'Unauthorized. Token missing or invalid.'], 401);
    exit();
}

// ✅ Role check
function checkRoleToken($allowedRoles, $user) {
    if (!in_array($user['role'], $allowedRoles)) {
        sendJsonResponse(['error' => 'Access denied for role: ' . $user['role']], 403);
        exit();
    }
}

// ✅ Authenticate and authorize
$user = authenticateByToken();
checkRoleToken(['admin', 'subadmin'], $user);

// ✅ Main logic
switch ($_SERVER['REQUEST_METHOD']) {
 case 'GET':
    global $pdo;

    // ✅ SINGLE USER BY ID
    if (isset($_GET['id']) && !empty($_GET['id'])) {
        $userId = (int)$_GET['id'];
        
        $stmt = $pdo->prepare("SELECT id, username, role, name, email, phone, created_at FROM users WHERE id = ?");
        $stmt->execute([$userId]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if (!$user) {
            sendJsonResponse(['error' => 'User not found'], 404);
        }
        
        sendJsonResponse(['success' => true, 'user' => $user]);
    }
    // ✅ ALL USERS
    else {
        $query = "SELECT id, username, role, name, email, phone, created_at FROM users";
        if (!empty($_GET['role'])) {
            $query .= " WHERE role = ?";
            $stmt = $pdo->prepare($query);
            $stmt->execute([$_GET['role']]);
        } else {
            $stmt = $pdo->query($query);
        }

        $users = $stmt->fetchAll();
        sendJsonResponse(['success' => true, 'users' => $users]);
    }
    break;

    case 'POST':
        $input = json_decode(file_get_contents('php://input'), true);
        $username = validateInput($input['username'] ?? '');
        $password = $input['password'] ?? '';
        $role = validateInput($input['role'] ?? '');
        $name = validateInput($input['name'] ?? '');
        $email = validateInput($input['email'] ?? '');
        $phone = validateInput($input['phone'] ?? '');

        if (empty($username) || empty($password) || empty($role) || empty($name) || empty($email)) {
            sendJsonResponse(['error' => 'Required fields missing'], 400);
        }

        global $pdo;

        // Check if username exists
        $stmt = $pdo->prepare("SELECT id FROM users WHERE username = ?");
        $stmt->execute([$username]);
        if ($stmt->fetch()) {
            sendJsonResponse(['error' => 'Username already exists'], 400);
        }

        $hashedPassword = hashPassword($password);

        $stmt = $pdo->prepare("INSERT INTO users (username, password, role, name, email, phone) VALUES (?, ?, ?, ?, ?, ?)");
        $stmt->execute([$username, $hashedPassword, $role, $name, $email, $phone]);

        sendJsonResponse(['success' => true]);
        break;

    

       case 'DELETE':
        // Get user ID from URL path
        $requestUri = $_SERVER['REQUEST_URI'];
        $pathParts = explode('/', $requestUri);
        $userId = end($pathParts);
        
        // Check if user ID is provided and valid
        if (!is_numeric($userId)) {
            sendJsonResponse(['error' => 'Valid user ID required'], 400);
        }
        
        $userId = (int)$userId;
        
        global $pdo;
        
        // Check if user exists
        $existingUser = getUserById($userId);
        if (!$existingUser) {
            sendJsonResponse(['error' => 'User not found'], 404);
        }
        
        // Prevent self-deletion
        if ($userId == $user['id']) {
            sendJsonResponse(['error' => 'Cannot delete your own account'], 400);
        }
        
        // Delete user from database
        $stmt = $pdo->prepare("DELETE FROM users WHERE id = ?");
        $success = $stmt->execute([$userId]);
        
        if ($success) {
            sendJsonResponse(['success' => true, 'message' => 'User deleted successfully']);
        } else {
            sendJsonResponse(['error' => 'Failed to delete user'], 500);
        }
        break;

           case 'PUT':
        // Get user ID from URL path
        $requestUri = $_SERVER['REQUEST_URI'];
        $pathParts = explode('/', $requestUri);
        $userId = end($pathParts);
        
        // Check if user ID is provided and valid
        if (!is_numeric($userId)) {
            sendJsonResponse(['error' => 'Valid user ID required'], 400);
        }
        
        $userId = (int)$userId;
        
        // Get input data
        $input = json_decode(file_get_contents('php://input'), true);
        $username = validateInput($input['username'] ?? '');
        $name = validateInput($input['name'] ?? '');
        $email = validateInput($input['email'] ?? '');
        $phone = validateInput($input['phone'] ?? '');
        $role = validateInput($input['role'] ?? '');
        $password = $input['password'] ?? '';

        // Validate required fields
        if (empty($username) || empty($name) || empty($email) || empty($role)) {
            sendJsonResponse(['error' => 'Required fields missing'], 400);
        }

        global $pdo;

        // Check if user exists
        $existingUser = getUserById($userId);
        if (!$existingUser) {
            sendJsonResponse(['error' => 'User not found'], 404);
        }

        // Check if username is taken by another user
        $stmt = $pdo->prepare("SELECT id FROM users WHERE username = ? AND id != ?");
        $stmt->execute([$username, $userId]);
        if ($stmt->fetch()) {
            sendJsonResponse(['error' => 'Username already taken by another user'], 400);
        }

        // Build update query
        $updateFields = [];
        $updateValues = [];

        $updateFields[] = "username = ?";
        $updateValues[] = $username;

        $updateFields[] = "name = ?";
        $updateValues[] = $name;

        $updateFields[] = "email = ?";
        $updateValues[] = $email;

        $updateFields[] = "phone = ?";
        $updateValues[] = $phone;

        $updateFields[] = "role = ?";
        $updateValues[] = $role;

        // Update password only if provided
        if (!empty($password)) {
            $hashedPassword = hashPassword($password);
            $updateFields[] = "password = ?";
            $updateValues[] = $hashedPassword;
        }

        $updateValues[] = $userId; // For WHERE clause

        $query = "UPDATE users SET " . implode(', ', $updateFields) . " WHERE id = ?";
        $stmt = $pdo->prepare($query);
        $success = $stmt->execute($updateValues);

        if ($success) {
            sendJsonResponse(['success' => true, 'message' => 'User updated successfully']);
        } else {
            sendJsonResponse(['error' => 'Failed to update user'], 500);
        }
        break;

        default:
        sendJsonResponse(['error' => 'Invalid request method'], 405);
        break;

}
?>
