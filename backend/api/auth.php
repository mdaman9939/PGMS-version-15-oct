<?php
require_once '../config/config.php';
require_once '../config/db.php';

// ✅ WILDCARD CORS - Kahi se bhi request allow karo
function setCorsHeaders() {
    header("Access-Control-Allow-Origin: *");
    header("Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS");
    header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With");
    header('Content-Type: application/json');
}

// CORS headers set karo
setCorsHeaders();

// Preflight request handle karo
if ($_SERVER['REQUEST_METHOD'] == 'OPTIONS') {
    http_response_code(200);
    exit();
}

// ✅ Token generate karne ka function
function generateAuthToken($userData) {
    $header = json_encode(['typ' => 'JWT', 'alg' => 'HS256']);
    $payload = json_encode([
        'user_id' => $userData['id'],
        'username' => $userData['username'],
        'role' => $userData['role'],
        'iat' => time(),
        'exp' => time() + (24 * 60 * 60) // 24 hours
    ]);
    
    $base64UrlHeader = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($header));
    $base64UrlPayload = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($payload));
    
    $signature = hash_hmac('sha256', $base64UrlHeader . "." . $base64UrlPayload, JWT_SECRET, true);
    $base64UrlSignature = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($signature));
    
    return $base64UrlHeader . "." . $base64UrlPayload . "." . $base64UrlSignature;
}

// ✅ Token verify karne ka function
function verifyAuthToken($token) {
    try {
        $tokenParts = explode('.', $token);
        if (count($tokenParts) != 3) {
            return false;
        }
        
        list($base64UrlHeader, $base64UrlPayload, $base64UrlSignature) = $tokenParts;
        
        $signature = hash_hmac('sha256', $base64UrlHeader . "." . $base64UrlPayload, JWT_SECRET, true);
        $base64UrlSignatureToVerify = str_replace(['+', '/', '='], ['-', '_', ''], base64_encode($signature));
        
        if ($base64UrlSignature !== $base64UrlSignatureToVerify) {
            return false;
        }
        
        $payload = json_decode(base64_decode(str_replace(['-', '_'], ['+', '/'], $base64UrlPayload)), true);
        
        // Check if token expired
        if (isset($payload['exp']) && $payload['exp'] < time()) {
            return false;
        }
        
        return $payload;
    } catch (Exception $e) {
        return false;
    }
}

// ✅ Config mein JWT_SECRET define karo (config.php mein)
// define('JWT_SECRET', 'your-super-secret-key-here');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $input = json_decode(file_get_contents('php://input'), true);
    $username = validateInput($input['username'] ?? '');
    $password = $input['password'] ?? '';
    $requestedRole = validateInput($input['role'] ?? '');

    // Validation
    if (empty($username) || empty($password)) {
        sendJsonResponse(['error' => 'Username and password required'], 400);
    }

    // Validate requested role
    $validRoles = ['admin', 'subadmin', 'worker', 'public'];
    if (!empty($requestedRole) && !in_array(strtolower($requestedRole), $validRoles)) {
        sendJsonResponse(['error' => 'Invalid role specified'], 400);
    }

    $user = getUserByUsername($username);
    
    if ($user && password_verify($password, $user['password'])) {
        // Role validation
        $userRole = $user['role'] ?? 'public';
        
        if (!empty($requestedRole) && strtolower($requestedRole) !== strtolower($userRole)) {
            sendJsonResponse(['error' => 'Role mismatch. Cannot login with different role.'], 403);
        }
        
        // ✅ TOKEN GENERATE KARO ROLE KE BASE PE
        $authToken = generateAuthToken($user);
        
        // Update last login
        global $pdo;
        try {
            $stmt = $pdo->prepare("UPDATE users SET last_login = NOW() WHERE id = ?");
            $stmt->execute([$user['id']]);
        } catch (Exception $e) {
            error_log("Login update error: " . $e->getMessage());
        }
        
        // Remove sensitive data
        unset($user['password']);
        
        // Define role-based permissions
        $rolePermissions = [
            'admin' => [
                'permissions' => ['full_access', 'manage_users', 'manage_content', 'manage_settings'],
                'level' => 4
            ],
            'subadmin' => [
                'permissions' => ['manage_content', 'manage_users_limited', 'view_settings'],
                'level' => 3
            ],
            'worker' => [
                'permissions' => ['manage_content', 'view_reports'],
                'level' => 2
            ],
            'public' => [
                'permissions' => ['view_content'],
                'level' => 1
            ]
        ];
        
        $user['role_info'] = $rolePermissions[$userRole] ?? $rolePermissions['public'];
        $user['is_authenticated'] = true;
        
        sendJsonResponse([
            'success' => true, 
            'user' => $user,
            'role' => $userRole,
            'token' => $authToken, // ✅ TOKEN SEND KARO
            'token_type' => 'Bearer',
            'expires_in' => 24 * 60 * 60, // 24 hours
            'requested_role' => $requestedRole ?: $userRole,
            'permissions' => $user['role_info']['permissions'] ?? [],
            'message' => 'Login successful'
        ]);
    } else {
        sendJsonResponse(['error' => 'Invalid credentials'], 401);
    }
}

// GET request - Token se authentication check karo
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $headers = getallheaders();
    $authHeader = $headers['Authorization'] ?? '';
    
    // ✅ TOKEN SE AUTHENTICATE KARO
    if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
        $token = $matches[1];
        $tokenData = verifyAuthToken($token);
        
        if ($tokenData) {
            // Token valid hai, user data fetch karo
            $user = getUserById($tokenData['user_id']);
            if ($user) {
                unset($user['password']);
                
                $rolePermissions = [
                    'admin' => ['full_access', 'manage_users', 'manage_content', 'manage_settings'],
                    'subadmin' => ['manage_content', 'manage_users_limited', 'view_settings'],
                    'worker' => ['manage_content', 'view_reports'],
                    'public' => ['view_content']
                ];
                
                $user['role_info'] = [
                    'role' => $user['role'] ?? 'public',
                    'permissions' => $rolePermissions[$user['role']] ?? $rolePermissions['public'],
                    'is_authenticated' => true
                ];
                
                sendJsonResponse([
                    'success' => true,
                    'user' => $user,
                    'is_logged_in' => true,
                    'token_valid' => true
                ]);
            } else {
                sendJsonResponse(['error' => 'User not found'], 404);
            }
        } else {
            sendJsonResponse(['error' => 'Invalid or expired token'], 401);
        }
    } else {
        sendJsonResponse([
            'success' => false,
            'error' => 'No token provided',
            'is_logged_in' => false
        ], 401);
    }
}

// DELETE request - Logout (client side token remove karega)
// DELETE request - Logout (client side token remove karega)
if ($_SERVER['REQUEST_METHOD'] === 'DELETE') {
    $headers = getallheaders();
    $authHeader = $headers['Authorization'] ?? '';
    
    // ✅ TOKEN VERIFY KARO (Optional - for logging)
    if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
        $token = $matches[1];
        $tokenData = verifyAuthToken($token);
        
        if ($tokenData) {
            error_log("✅ User logout: User ID " . $tokenData['user_id']);
            
            // ✅ Optional: Token ko database se invalidate karo (agar use kar rahe ho)
            // invalidateToken($token);
        }
    }
    
    // ✅ Session clear karo (agar koi session hai toh)
    if (session_status() === PHP_SESSION_NONE) {
        session_start();
    }
    $_SESSION = array();
    session_destroy();
    
    sendJsonResponse([
        'success' => true, 
        'message' => 'Logged out successfully',
        'logout_time' => date('Y-m-d H:i:s')
    ]);
}

// ✅ Helper function - Token se user authenticate karo
function authenticateByToken() {
    $headers = getallheaders();
    $authHeader = $headers['Authorization'] ?? '';
    
    if (preg_match('/Bearer\s+(.*)$/i', $authHeader, $matches)) {
        $token = $matches[1];
        $tokenData = verifyAuthToken($token);
        
        if ($tokenData) {
            $user = getUserById($tokenData['user_id']);
            if ($user) {
                return $user;
            }
        }
    }
    
    sendJsonResponse(['error' => 'Authentication required'], 401);
    exit();
}

// Helper function to validate role
function validateUserRole($requiredRole) {
    $user = authenticateByToken();
    $userRole = $user['role'] ?? 'public';
    
    $roleHierarchy = [
        'admin' => 4,
        'subadmin' => 3,
        'worker' => 2,
        'public' => 1
    ];
    
    $userRoleLevel = $roleHierarchy[$userRole] ?? 1;
    $requiredRoleLevel = $roleHierarchy[$requiredRole] ?? 1;
    
    return $userRoleLevel >= $requiredRoleLevel;
}

// Helper function to check specific permission
function hasPermission($permission) {
    $user = authenticateByToken();
    $userRole = $user['role'] ?? 'public';
    
    $rolePermissions = [
        'admin' => ['full_access', 'manage_users', 'manage_content', 'manage_settings'],
        'subadmin' => ['manage_content', 'manage_users_limited', 'view_settings'],
        'worker' => ['manage_content', 'view_reports'],
        'public' => ['view_content']
    ];
    
    $permissions = $rolePermissions[$userRole] ?? $rolePermissions['public'];
    return in_array($permission, $permissions);
}

// ✅ Additional helper function
function getUserById($id) {
    global $pdo;
    try {
        $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
        $stmt->execute([$id]);
        return $stmt->fetch(PDO::FETCH_ASSOC);
    } catch (Exception $e) {
        error_log("Get user by ID error: " . $e->getMessage());
        return false;
    }
}
?>